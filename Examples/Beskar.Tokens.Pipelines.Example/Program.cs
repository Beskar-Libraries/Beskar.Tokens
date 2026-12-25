using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.DependencyInjection;
using Beskar.Pipelines;
using Beskar.Pipelines.AspNetCore.Http;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Pipelines.DependencyInjection;
using Beskar.Pipelines.Mqtt.Options;
using Beskar.Pipelines.Mqtt.Revocation;
using Beskar.Pipelines.Transports;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Pipelines.DependencyInjection;
using Beskar.Tokens.Pipelines.Example.Jobs;
using Beskar.Tokens.Pipelines.Example.Serialization;
using Beskar.Tokens.Stores;

namespace Beskar.Tokens.Pipelines.Example;

/// <summary>
/// Standalone two-node cluster example demonstrating real declarative <c>Beskar.Pipelines</c> <c>[HttpEndpoint]</c>
/// commands and queries powered by <see cref="CompositePipelineTokenAuthenticator"/> (PASETO v4.local, JWT HS256,
/// and prefixed <c>bsk_live_...</c> API keys), a compile-time <see cref="Security.PipelinePermissionStage{TRequest, TResponse}"/>
/// enforcing O(1) bitmask permissions with scoped project groups, idempotent replay, domain events, transport-agnostic
/// dispatch, and MQTT v5.0 cluster-wide token revocation.
/// </summary>
public static class Program
{
   /// <summary>Runs the <c>Beskar.Tokens.Pipelines</c> live endpoint cluster example.</summary>
   public static async Task Main()
   {
      Console.WriteLine("=== Beskar.Tokens.Pipelines Real Endpoint Cluster Example ===");
      Console.WriteLine();

      var sharedKey = RandomNumberGenerator.GetBytes(32);
      using var keyTemplate = new InMemorySymmetricTokenKeyProvider("cluster-v1", sharedKey);
      var sharedApiKeyStore = new InMemoryApiKeyStore();

      var endPoint = new MemoryEndPoint($"beskar-pipelines-example-{Guid.NewGuid():N}");
      var broker = MqttServerFactory.CreateBuilder()
         .UseMemory(endPoint)
         .WithDefaultClientIdGenerator()
         .Build();

      await broker.StartAsync();

      var clientA = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));
      var clientB = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      await clientA.ConnectAsync(new ConnectOptionsBuilder(endPoint).WithClientId("pipeline-node-a").WithProtocolVersion(MqttProtocolVersion.V50).Build());
      await clientB.ConnectAsync(new ConnectOptionsBuilder(endPoint).WithClientId("pipeline-node-b").WithProtocolVersion(MqttProtocolVersion.V50).Build());

      try
      {
         const string clusterHmacSecret = "pipelines-mqtt-revocation-secret-32!";
         await using var syncA = new MqttTokenRevocationSync(clientA, options: new MqttPipelineOptions { NodeId = "node-a", HmacSecret = clusterHmacSecret });
         await using var syncB = new MqttTokenRevocationSync(clientB, options: new MqttPipelineOptions { NodeId = "node-b", HmacSecret = clusterHmacSecret });

         await syncA.StartAsync();
         await syncB.StartAsync();

         await using var nodeA = BuildIssuerNode(keyTemplate, sharedApiKeyStore, syncA);
         await using var nodeB = BuildEndpointNode(keyTemplate, sharedApiKeyStore, syncB);

         await nodeB.StartAsync();

         try
         {
            var authA = nodeA.GetRequiredService<ITokenAuthenticator>();
            var apiKeysA = nodeA.GetRequiredService<IApiKeyService>();
            var jwtA = nodeA.GetRequiredService<IJwtTokenService>();
            var revBridgeA = nodeA.GetRequiredService<PipelinesRevocationBridge>();
            var revBridgeB = nodeB.Services.GetRequiredService<PipelinesRevocationBridge>();
            var membershipsB = nodeB.Services.GetRequiredService<IPermissionMembershipStore>();
            var jobStoreB = nodeB.Services.GetRequiredService<InMemoryJobStore>();

            var pasetoToken = authA.IssueToken(new PipelinePrincipal(
               userId: "ops-42",
               displayName: "Operations Bot",
               tenantId: "tenant-eu",
               roles: ["ClusterRoot", "RestrictedAdmin"],
               scopes: ["jobs:read", "jobs:dispatch"],
               expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(15),
               tokenId: "tok-paseto-01"));

            var readOnlyJwt = jwtA.Issue(new JwtIssueRequest
            {
               Algorithm = JwtAlgorithm.HS256,
               Subject = "viewer-7",
               TenantId = "tenant-eu",
               Roles = ["Operator"],
               Scopes = ["jobs:read"],
               Lifetime = TimeSpan.FromMinutes(15)
            }).Success!;

            var scopedMemberJwt = jwtA.Issue(new JwtIssueRequest
            {
               Algorithm = JwtAlgorithm.HS256,
               Subject = "eng-bob",
               TenantId = "tenant-eu",
               Lifetime = TimeSpan.FromMinutes(15)
            }).Success!;

            var apiKey = (await apiKeysA.CreateAsync(new ApiKeyCreateRequest
            {
               OwnerId = "svc-runner",
               TenantId = "tenant-eu",
               Name = "Job Runner Key",
               Scopes = ["jobs:dispatch"],
               PermissionMask = PipelineDemoPermissionMask.JobsDispatch.ToCompactString()
            })).Success;

            using var http = new HttpClient { BaseAddress = new Uri(nodeB.Urls.First()) };

            // 1. Unauthenticated request rejected by Beskar.Pipelines AuthorizationStage before handler execution
            var (anonStatus, _) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-apollo/jobs", "{\"queueName\":\"build\",\"payload\":\"sha=1\"}");
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"1. Anonymous POST .../jobs -> {anonStatus} (clusterSynced={revBridgeA.IsClusterSynced})."));

            // 2. PASETO v4.local Bearer -> real compiled [HttpEndpoint] with [Idempotent] replay + domain event fan-out
            var (pasetoStatus, pasetoBody, corrId, replay1) = await PostJsonWithMetaAsync(
               http,
               "/tenants/tenant-eu/projects/proj-apollo/jobs",
               "{\"queueName\":\"build\",\"payload\":\"sha=abc123\"}",
               pasetoToken,
               idempotencyKey: "dispatch-001");

            var (replayStatus, replayBody, _, replay2) = await PostJsonWithMetaAsync(
               http,
               "/tenants/tenant-eu/projects/proj-apollo/jobs",
               "{\"queueName\":\"build\",\"payload\":\"sha=abc123\"}",
               pasetoToken,
               idempotencyKey: "dispatch-001");

            var dispatched = JsonSerializer.Deserialize(pasetoBody, PipelineExampleJsonContext.Default.JobDispatchedResponse)!;
            Console.WriteLine(string.Create(
               CultureInfo.InvariantCulture,
               $"2. PASETO POST .../jobs -> {pasetoStatus} (jobId='{dispatched.JobId}', corrId='{corrId}', events={jobStoreB.EventsObserved}), idempotent replay={replayStatus} (X-Idempotent-Replay='{replay2}', sameBody={pasetoBody == replayBody}, firstReplay='{replay1}')."));

            // 3. Explicit deny inside PipelinePermissionStage (RestrictedAdmin denies cluster:shutdown)
            var (shutdownStatus, shutdownBody) = await PostJsonAsync(http, "/tenants/tenant-eu/cluster/shutdown", "{\"reason\":\"drill\"}", pasetoToken);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"3. Explicit deny POST .../cluster/shutdown -> {shutdownStatus} ({shutdownBody})."));

            // 4. Scope-attenuated JWT HS256 (Operator role capped to jobs:read)
            var (jwtGetStatus, _) = await GetAsync(http, $"/tenants/tenant-eu/projects/proj-apollo/jobs/{dispatched.JobId}", readOnlyJwt);
            var (jwtPostStatus, jwtPostBody) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-apollo/jobs", "{\"queueName\":\"build\",\"payload\":\"denied\"}", readOnlyJwt);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"4. Scope-attenuated JWT -> GET={jwtGetStatus}, POST={jwtPostStatus} ({jwtPostBody})."));

            // 5. Prefixed API key (bsk_live_...) authenticated natively through Beskar.Pipelines AuthorizationStage
            var (keyPostStatus, keyPostBody) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-apollo/jobs", "{\"queueName\":\"ci\",\"payload\":\"run-9\"}", apiKey.PlaintextKey);
            var keyJob = JsonSerializer.Deserialize(keyPostBody, PipelineExampleJsonContext.Default.JobDispatchedResponse)!;
            var (keyGetStatus, _) = await GetAsync(http, $"/tenants/tenant-eu/projects/proj-apollo/jobs/{keyJob.JobId}", apiKey.PlaintextKey);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"5. Prefixed API key (bsk_live_...) -> POST={keyPostStatus} (jobId='{keyJob.JobId}'), implied GET={keyGetStatus}."));

            // 6. Scoped project-local group grants access on proj-apollo only without reissuing JWT
            await membershipsB.UpsertGroupAsync("proj-apollo:operators", "Apollo Operators", "tenant-eu", PermissionScope.Project("proj-apollo"));
            await membershipsB.AssignRoleToGroupAsync("proj-apollo:operators", "Operator", "tenant-eu", PermissionScope.Project("proj-apollo"));

            var (bobBefore, _) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-apollo/jobs", "{\"queueName\":\"deploy\",\"payload\":\"v1\"}", scopedMemberJwt);
            await membershipsB.AddMemberToGroupAsync("proj-apollo:operators", "eng-bob", "tenant-eu");
            var (bobApollo, _) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-apollo/jobs", "{\"queueName\":\"deploy\",\"payload\":\"v2\"}", scopedMemberJwt);
            var (bobZeus, _) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-zeus/jobs", "{\"queueName\":\"deploy\",\"payload\":\"v2\"}", scopedMemberJwt);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"6. Project-local group join -> Bob before={bobBefore}, proj-apollo={bobApollo}, proj-zeus={bobZeus}."));

            // 7. Transport-agnostic dispatch: exact same GetJobStatusQuery over InMemoryTransportContext (zero HTTP)
            await using (var scope = nodeB.Services.CreateAsyncScope())
            {
               var dispatcher = scope.ServiceProvider.GetRequiredService<IPipelineDispatcher>();
               var transport = new InMemoryTransportContext().WithMetadata("Authorization", $"Bearer {apiKey.PlaintextKey}");
               var inMemResult = await dispatcher.SendAsync(new GetJobStatusQuery("tenant-eu", "proj-apollo", keyJob.JobId), transport);
               Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"7. Transport-agnostic InMemory dispatch -> ok={inMemResult.IsSuccess}, transport='{inMemResult.Value?.Transport}', status='{inMemResult.Value?.Status}'."));
            }

            // 8. MQTT v5.0 cluster revocation immediately rejects the PASETO token on Node B's HTTP endpoint
            await revBridgeA.RevokeAndBroadcastAsync("tok-paseto-01", DateTimeOffset.UtcNow.AddMinutes(15));
            await WaitUntilAsync(() => revBridgeB.IsRevoked("tok-paseto-01".AsSpan()));

            var (revokedStatus, _) = await PostJsonAsync(http, "/tenants/tenant-eu/projects/proj-apollo/jobs", "{\"queueName\":\"build\",\"payload\":\"after-revoke\"}", pasetoToken);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"8. MQTT v5.0 cluster revocation -> Node B HTTP endpoint rejects revoked PASETO with {revokedStatus}."));
         }
         finally
         {
            await nodeB.StopAsync();
         }
      }
      finally
      {
         await clientB.DisconnectAsync(new DisconnectOptions());
         await clientA.DisconnectAsync(new DisconnectOptions());
         await broker.StopAsync();
      }

      Console.WriteLine();
      Console.WriteLine("Beskar.Tokens.Pipelines example completed cleanly.");
   }

   private static ServiceProvider BuildIssuerNode(
      InMemorySymmetricTokenKeyProvider keyTemplate,
      IApiKeyStore sharedApiKeyStore,
      ITokenRevocationStore revocationStore)
   {
      var services = new ServiceCollection();
      services.AddSingleton(sharedApiKeyStore);
      services.AddSingleton(revocationStore);
      services.AddBeskarTokens(symmetricKeyTemplate: keyTemplate);
      services.AddBeskarPermissionSet<PipelineDemoPermissionMask, PipelineDemoPermissionCatalog>();
      services.AddBeskarTokensPipelinesBridge(new CompositePipelineTokenOptions
      {
         DefaultIssueFormat = TokenFormat.PasetoV4Local,
         JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }
      });

      return services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });
   }

   private static WebApplication BuildEndpointNode(
      InMemorySymmetricTokenKeyProvider keyTemplate,
      IApiKeyStore sharedApiKeyStore,
      ITokenRevocationStore revocationStore)
   {
      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<InMemoryJobStore>();
      builder.Services.AddSingleton(sharedApiKeyStore);

      builder.Services.AddBeskarTokens(symmetricKeyTemplate: keyTemplate);
      builder.Services.AddBeskarPermissionSet<PipelineDemoPermissionMask, PipelineDemoPermissionCatalog>();

      builder.Services
         .AddBeskarPipelines()
         .UseTokenRevocationStore(revocationStore)
         .AddGeneratedPipelineHandlers();

      builder.Services.AddBeskarTokensPipelinesBridge(new CompositePipelineTokenOptions
      {
         DefaultIssueFormat = TokenFormat.PasetoV4Local,
         JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }
      });

      var app = builder.Build();
      app.MapGeneratedPipelineEndpoints(PipelineExampleJsonContext.Default);
      return app;
   }

   private static async Task<(int StatusCode, string Body)> GetAsync(HttpClient client, string path, string? bearerToken = null)
   {
      using var request = new HttpRequestMessage(HttpMethod.Get, path);

      if (!string.IsNullOrEmpty(bearerToken))
      {
         request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
      }

      using var response = await client.SendAsync(request);
      var body = await response.Content.ReadAsStringAsync();
      return ((int)response.StatusCode, body);
   }

   private static async Task<(int StatusCode, string Body)> PostJsonAsync(HttpClient client, string path, string json, string? bearerToken = null)
   {
      var (status, body, _, _) = await PostJsonWithMetaAsync(client, path, json, bearerToken, idempotencyKey: null);
      return (status, body);
   }

   private static async Task<(int StatusCode, string Body, string CorrelationId, string ReplayHeader)> PostJsonWithMetaAsync(
      HttpClient client,
      string path,
      string json,
      string? bearerToken,
      string? idempotencyKey)
   {
      using var request = new HttpRequestMessage(HttpMethod.Post, path)
      {
         Content = new StringContent(json, Encoding.UTF8, "application/json")
      };

      if (!string.IsNullOrEmpty(bearerToken))
      {
         request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
      }

      if (!string.IsNullOrEmpty(idempotencyKey))
      {
         request.Headers.Add("Idempotency-Key", idempotencyKey);
      }

      using var response = await client.SendAsync(request);
      var body = await response.Content.ReadAsStringAsync();
      var corrId = response.Headers.TryGetValues("X-Correlation-Id", out var c) ? c.FirstOrDefault() ?? string.Empty : string.Empty;
      var replay = response.Headers.TryGetValues("X-Idempotent-Replay", out var r) ? r.FirstOrDefault() ?? string.Empty : string.Empty;
      return ((int)response.StatusCode, body, corrId, replay);
   }

   private static async Task WaitUntilAsync(Func<bool> predicate)
   {
      var deadline = DateTimeOffset.UtcNow.AddSeconds(5);

      while (!predicate() && DateTimeOffset.UtcNow < deadline)
      {
         await Task.Delay(10).ConfigureAwait(false);
      }
   }
}
