using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.DependencyInjection;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Pipelines.Mqtt.Options;
using Beskar.Pipelines.Mqtt.Revocation;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Pipelines;
using Beskar.Tokens.Secrets;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class EcosystemAdaptersAndDiTests
{
   [Test]
   public async Task BeskarSecretsAdapterRotatesAndRevokesSymmetricAndAsymmetricKeysSeamlessly()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var symRing = new InMemoryKeyRing(clock);
      symRing.CreateKey("tokens-sym", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);
      symRing.CreateKey("wrong-purpose", CipherAlgorithm.Aes256Gcm, KeyPurpose.EnvelopeEncryption);

      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("tokens-ec", SigningAlgorithm.EcdsaP384Sha384);

      var symProvider = new SecretsSymmetricTokenKeyProvider(symRing, "tokens-sym", KeyPurpose.SymmetricSigning);
      var wrongPurposeProvider = new SecretsSymmetricTokenKeyProvider(symRing, "wrong-purpose", KeyPurpose.SymmetricSigning);
      var asymProvider = new SecretsAsymmetricTokenKeyProvider(asymRing, "tokens-ec");

      var buf = new byte[32];
      var wrongRes = wrongPurposeProvider.TryExportActiveKey(buf, out _, out _);
      await Assert.That(wrongRes.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      var jwt = new JwtTokenService(symProvider, asymProvider, timeProvider: clock);
      var paseto = new PasetoTokenService(symProvider, asymProvider, timeProvider: clock);

      var jwtV1 = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.ES384, Subject = "u1" }).Success!;
      var p3PubV1 = paseto.Issue(new PasetoIssueRequest { Version = PasetoVersion.V3, Purpose = PasetoPurpose.Public, Subject = "u1" }).Success!;
      var p4LocV1 = paseto.Issue(new PasetoIssueRequest { Version = PasetoVersion.V4, Purpose = PasetoPurpose.Local, Subject = "u1" }).Success!;

      symRing.RotateKey("tokens-sym");
      asymRing.RotateKey("tokens-ec");

      var jwtV2 = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.ES384, Subject = "u1" }).Success!;

      var v1JwtCheck = jwt.Validate(jwtV1.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES384] });
      var v2JwtCheck = jwt.Validate(jwtV2.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES384] });
      var v1P3Check = paseto.Validate(p3PubV1.AsSpan());
      var v1P4Check = paseto.Validate(p4LocV1.AsSpan());

      await Assert.That(v1JwtCheck.Success!.VerifiedKeyId).IsEqualTo("tokens-ec:v1");
      await Assert.That(v2JwtCheck.Success!.VerifiedKeyId).IsEqualTo("tokens-ec:v2");
      await Assert.That(v1P3Check.Success!.VerifiedKeyId).IsEqualTo("tokens-ec:v1");
      await Assert.That(v1P4Check.Success!.VerifiedKeyId).IsEqualTo("tokens-sym:v1");

      asymRing.RevokeKey("tokens-ec", 1);
      symRing.RevokeKey("tokens-sym", 1);

      var revokedJwt = jwt.Validate(jwtV1.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES384] });
      var revokedP4 = paseto.Validate(p4LocV1.AsSpan());
      await Assert.That(revokedJwt.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);
      await Assert.That(revokedP4.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);
   }

   [Test]
   public async Task PipelinesMqttRevocationBridgeSyncsRevocationsAndCompositeAuthenticatorHandlesAllFormats()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var endPoint = new MemoryEndPoint($"beskar-tok-mqtt-{Guid.NewGuid():N}");
      var broker = MqttServerFactory.CreateBuilder()
         .UseMemory(endPoint)
         .WithDefaultClientIdGenerator()
         .Build();

      await broker.StartAsync();

      var clientA = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));
      var clientB = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      await clientA.ConnectAsync(new ConnectOptionsBuilder(endPoint).WithClientId("tok-a").WithProtocolVersion(MqttProtocolVersion.V50).Build());
      await clientB.ConnectAsync(new ConnectOptionsBuilder(endPoint).WithClientId("tok-b").WithProtocolVersion(MqttProtocolVersion.V50).Build());

      try
      {
         const string secret = "pipelines-mqtt-revocation-key-32!";
         var signalStoreB = new SignalingRevocationStore(clock);

         await using var syncA = new MqttTokenRevocationSync(clientA, options: new MqttPipelineOptions { NodeId = "node-a", HmacSecret = secret }, timeProvider: clock);
         await using var syncB = new MqttTokenRevocationSync(clientB, innerStore: signalStoreB, options: new MqttPipelineOptions { NodeId = "node-b", HmacSecret = secret }, timeProvider: clock);

         await syncA.StartAsync();
         await syncB.StartAsync();

         var revA = new PipelinesRevocationBridge(syncA);
         var revB = new PipelinesRevocationBridge(syncB);

         using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pipe", clock);
         var apiStore = new InMemoryApiKeyStore();
         var apiKeySvcA = new ApiKeyService(apiStore, sym, revA, timeProvider: clock);
         var apiKeySvcB = new ApiKeyService(apiStore, sym, revB, timeProvider: clock);
         var jwtSvcB = new JwtTokenService(sym, revocationProvider: revB, timeProvider: clock);
         var pasetoSvcA = new PasetoTokenService(sym, revocationProvider: revA, timeProvider: clock);
         var pasetoSvcB = new PasetoTokenService(sym, revocationProvider: revB, timeProvider: clock);

         var authA = new CompositePipelineTokenAuthenticator(
            new JwtTokenService(sym, revocationProvider: revA, timeProvider: clock),
            pasetoSvcA,
            apiKeySvcA,
            clock,
            new CompositePipelineTokenOptions { DefaultIssueFormat = TokenFormat.PasetoV4Local });

         var authB = new CompositePipelineTokenAuthenticator(jwtSvcB, pasetoSvcB, apiKeySvcB, clock);

         var principal = new PipelinePrincipal(
            "user-88",
            "Alice",
            "tenant-1",
            ["Writer"],
            ["orders:read", "orders:write"],
            clock.GetUtcNow().AddMinutes(15),
            "jti-cluster-1");

         var pasetoToken = authA.IssueToken(principal);
         await Assert.That(authB.TryAuthenticate(pasetoToken.AsSpan(), out var verifiedPrincipal)).IsTrue();
         await Assert.That(verifiedPrincipal!.UserId).IsEqualTo("user-88");

         var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(TestApiPermissionCatalog.Instance);
         var permEngine = new PermissionPolicyEngine<TestApiPermissionMask>(TestApiPermissionCatalog.Instance, clock);
         var writeAllowed = permEngine.Evaluate(verifiedPrincipal, roleStore, TestApiPermissionMask.OrdersWrite);
         var adminDenied = permEngine.Evaluate(verifiedPrincipal, roleStore, TestApiPermissionMask.AdminRoot);
         await Assert.That(writeAllowed.IsAllowed).IsTrue();
         await Assert.That(adminDenied.IsAllowed).IsFalse();

         await revA.RevokeAndBroadcastAsync("jti-cluster-1", principal.ExpiresAtUtc);
         await signalStoreB.WaitForRevokedAsync("jti-cluster-1", TimeSpan.FromSeconds(5));
         await Assert.That(authB.TryAuthenticate(pasetoToken.AsSpan(), out _)).IsFalse();

         var issuedKey = (await apiKeySvcA.CreateAsync(new ApiKeyCreateRequest { OwnerId = "bot-1", Scopes = ["orders:read"] })).Success;
         await Assert.That(authB.TryAuthenticate(issuedKey.PlaintextKey.AsSpan(), out var keyPrincipal)).IsTrue();
         await Assert.That(keyPrincipal!.UserId).IsEqualTo("bot-1");

         await revA.RevokeAndBroadcastAsync(issuedKey.Record.PublicId, clock.GetUtcNow().AddHours(1));
         await signalStoreB.WaitForRevokedAsync(issuedKey.Record.PublicId, TimeSpan.FromSeconds(5));
         await Assert.That(authB.TryAuthenticate(issuedKey.PlaintextKey.AsSpan(), out _)).IsFalse();
      }
      finally
      {
         await clientB.DisconnectAsync(new DisconnectOptions());
         await clientA.DisconnectAsync(new DisconnectOptions());
         await broker.StopAsync();
      }
   }

   [Test]
   public async Task AuditAdapterRecordsHashChainedEventsWithoutLeakingSecrets()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      services.AddBeskarTokensAudit(new TokenAuditOptions { AuditSuccessfulValidations = true, AuditAllowedPermissions = true });
      services.AddBeskarTokens();
      services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>(auditAllowedChecks: true);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var apiKeys = provider.GetRequiredService<IApiKeyService>();
      var jwt = provider.GetRequiredService<IJwtTokenService>();
      var permEngine = provider.GetRequiredService<PermissionPolicyEngine<TestApiPermissionMask>>();
      var auditSink = provider.GetRequiredService<BeskarTokensAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      var created = (await apiKeys.CreateAsync(new ApiKeyCreateRequest { OwnerId = "u1", TenantId = "tenant-z" })).Success;
      await apiKeys.ValidateAsync(created.PlaintextKey.AsMemory());
      await apiKeys.RevokeAsync(created.Record.PublicId);

      var token = jwt.Issue(new JwtIssueRequest { Subject = "u1", TenantId = "tenant-z" }).Success!;
      jwt.Validate(token.AsSpan());

      var denyReq = new PermissionEvaluationRequest<TestApiPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         TenantId = "tenant-z",
         GrantedMask = TestApiPermissionMask.OrdersRead,
         RequiredMask = TestApiPermissionMask.AdminRoot,
         Resource = "admin/panel"
      };
      permEngine.Evaluate(in denyReq);

      await auditSink.FlushAsync();

      var records = memorySink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(6);
      await Assert.That(auditSink.TotalDropped).IsEqualTo(0L);
      await Assert.That(auditSink.TotalFailed).IsEqualTo(0L);

      var secretSegment = created.PlaintextKey.Split('_')[^1];

      for (var i = 0; i < records.Count; i++)
      {
         await Assert.That(records[i].Message?.Contains(secretSegment, StringComparison.Ordinal) ?? false).IsFalse();
      }

      var tenantRecords = records.Where(static r => r.ScopeId == "tenant-z").OrderBy(static r => r.ScopeSequence.Value).ToList();
      var verified = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(tenantRecords));
      await Assert.That(verified.IsValid).IsTrue();
      await Assert.That(verified.VerifiedCount).IsEqualTo(6);
   }

   [Test]
   public async Task AspNetCoreHeaderExtractorAndMiddlewareAuthenticateRequestsAndRejectControlInjection()
   {
      var bearerOk = TokenHeaderExtractor.TryExtractBearer("Bearer abc.def.ghi".AsSpan(), out var extracted);
      var extractedStr = bearerOk ? new string(extracted) : string.Empty;
      await Assert.That(bearerOk).IsTrue();
      await Assert.That(extractedStr).IsEqualTo("abc.def.ghi");
      await Assert.That(TokenHeaderExtractor.TryExtractBearer("Bearer abc\r\nX-Injected: 1".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractApiKey("bsk_live_key\n".AsSpan(), out _)).IsFalse();

      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "web");
      var jwt = new JwtTokenService(sym);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym);

      var validJwt = jwt.Issue(new JwtIssueRequest { Subject = "web-user", TenantId = "t-web", Roles = ["Writer"] }).Success!;
      var validKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest { OwnerId = "web-bot", TenantId = "t-web" })).Success.PlaintextKey;

      var nextCalled = false;
      var middleware = new BeskarTokenAuthenticationMiddleware(
         _ =>
         {
            nextCalled = true;
            return Task.CompletedTask;
         },
         jwt,
         apiKeyService: apiKeys);

      var ctxJwt = new DefaultHttpContext();
      ctxJwt.Request.Headers.Authorization = $"Bearer {validJwt}";
      await middleware.InvokeAsync(ctxJwt);
      await Assert.That(nextCalled).IsTrue();
      await Assert.That(ctxJwt.GetBeskarAuthContext().SubjectId).IsEqualTo("web-user");
      await Assert.That(ctxJwt.GetBeskarAuthContext().Format).IsEqualTo(TokenFormat.Jwt);

      nextCalled = false;
      var ctxKey = new DefaultHttpContext();
      ctxKey.Request.Headers["X-Api-Key"] = validKey;
      await middleware.InvokeAsync(ctxKey);
      await Assert.That(nextCalled).IsTrue();
      await Assert.That(ctxKey.GetBeskarAuthContext().SubjectId).IsEqualTo("web-bot");
      await Assert.That(ctxKey.GetBeskarAuthContext().Format).IsEqualTo(TokenFormat.ApiKey);

      nextCalled = false;
      var ctxBad = new DefaultHttpContext();
      ctxBad.Response.Body = new MemoryStream();
      ctxBad.Request.Headers.Authorization = "Bearer invalid.token.here";
      await middleware.InvokeAsync(ctxBad);
      await Assert.That(nextCalled).IsFalse();
      await Assert.That(ctxBad.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);
   }

   [Test]
   public async Task MultipleBuildServiceProviderCallsCloneSymmetricKeyMaterialIndependently()
   {
      using var template = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "shared");
      var services = new ServiceCollection();
      services.AddBeskarTokens(symmetricKeyTemplate: template);

      var provider1 = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
      var provider2 = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });

      try
      {
         var jwt1 = provider1.GetRequiredService<IJwtTokenService>();
         var token = jwt1.Issue(new JwtIssueRequest { Subject = "u-clone" }).Success!;

         await provider1.DisposeAsync();

         var jwt2 = provider2.GetRequiredService<IJwtTokenService>();
         var validated = jwt2.Validate(token.AsSpan());
         await Assert.That(validated.Failed).IsFalse();
         await Assert.That(validated.Success!.Subject).IsEqualTo("u-clone");
      }
      finally
      {
         await provider2.DisposeAsync();
      }
   }

   [Test]
   public async Task AuditSinkClassifiesPasswordEventsAndInvokesShieldedPermissionDropCallback()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      services.AddBeskarTokensAudit(new TokenAuditOptions
      {
         AuditSuccessfulValidations = false,
         AuditAllowedPermissions = true
      });

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var sink = provider.GetRequiredService<BeskarTokensAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();
      var now = new DateTimeOffset(2026, 12, 24, 15, 0, 0, TimeSpan.Zero);

      sink.Record(new TokenAuditEvent(
         now,
         TokenAuditAction.PasswordVerified,
         TokenFormat.PasswordHash,
         "u1",
         "t1",
         null,
         null,
         true));
      sink.Record(new TokenAuditEvent(
         now,
         TokenAuditAction.PasswordRehashed,
         TokenFormat.PasswordHash,
         "u1",
         "t1",
         null,
         null,
         true));
      sink.Record(new TokenAuditEvent(
         now,
         TokenAuditAction.PasswordVerificationFailed,
         TokenFormat.PasswordHash,
         "u1",
         "t1",
         null,
         null,
         false,
         TokenErrorCode.InvalidSignature));

      await sink.FlushAsync();

      var records = memorySink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(2);
      await Assert.That(records.Any(static r => r.Severity == AuditSeverity.Notice && r.EventCode.Contains("PasswordRehashed", StringComparison.Ordinal))).IsTrue();
      await Assert.That(records.Any(static r => r.Severity == AuditSeverity.Warning && r.EventCode.Contains("PasswordVerificationFailed", StringComparison.Ordinal))).IsTrue();

      var permissionDrops = 0;
      var blockingSink = new BlockingAuditSink();
      var dropServices = new ServiceCollection();
      dropServices.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddSink(blockingSink);
      await using var dropProvider = dropServices.BuildServiceProvider();
      var recorder = dropProvider.GetRequiredService<IAuditRecorder>();

      await using var tinySink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         AuditAllowedPermissions = true,
         MaxQueuedEvents = 1,
         OnPermissionEventDropped = _ =>
         {
            Interlocked.Increment(ref permissionDrops);
            throw new InvalidOperationException("Callback boom");
         }
      });

      var permEvent = new PermissionAuditEvent(
         now,
         "u1",
         "t1",
         "orders/1",
         "GET",
         true,
         PermissionDenyReason.None,
         "orders:read",
         string.Empty);

      try
      {
         tinySink.OnEvaluated(in permEvent);
         await blockingSink.WaitUntilEnteredAsync(TimeSpan.FromSeconds(5));

         tinySink.OnEvaluated(in permEvent);
         tinySink.OnEvaluated(in permEvent);
      }
      finally
      {
         blockingSink.Release();
      }

      await Assert.That(permissionDrops).IsGreaterThanOrEqualTo(1);
      await Assert.That(tinySink.TotalDropped).IsGreaterThanOrEqualTo(1L);
   }

   [Test]
   public async Task CompositePipelineTokenAuthenticatorRejectsNonIssuableDefaultFormat()
   {
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "cmp");
      var jwt = new JwtTokenService(sym);
      var paseto = new PasetoTokenService(sym);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym);

      TokenFormat[] nonIssuable = [TokenFormat.ApiKey, TokenFormat.Totp, TokenFormat.PasswordHash, TokenFormat.ActionToken];

      for (var i = 0; i < nonIssuable.Length; i++)
      {
         var threw = false;

         try
         {
            _ = new CompositePipelineTokenAuthenticator(
               jwt,
               paseto,
               apiKeys,
               options: new CompositePipelineTokenOptions { DefaultIssueFormat = nonIssuable[i] });
         }
         catch (ArgumentOutOfRangeException)
         {
            threw = true;
         }

         await Assert.That(threw).IsTrue();
      }
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsyncEnumerable(IReadOnlyList<AuditRecord> items)
   {
      for (var i = 0; i < items.Count; i++)
      {
         yield return items[i];
         await Task.Yield();
      }
   }
}
