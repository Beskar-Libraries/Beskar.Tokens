using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.DependencyInjection;
using Beskar.Pipelines.Auth;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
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
using Beskar.Tokens.Secrets.DependencyInjection;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class AdaptersHardeningTests
{
   [Test]
   public async Task AspNetCoreRevokingLastRoleDoesNotEscalateAndApiKeysDoNotInheritOwnerRolesOrMfa()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "adm", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      app.MapGet("/admin/root", static () => Results.Text("root"))
         .RequirePermissions(TestApiPermissionMask.AdminRoot);

      app.MapGet("/mfa/orders", static () => Results.Text("mfa-orders"))
         .RequirePermissions(TestApiPermissionMask.OrdersRead, requireMfa: true, maxMfaAge: TimeSpan.FromMinutes(10));

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         var memberships = app.Services.GetRequiredService<IPermissionMembershipStore>();
         var elevations = app.Services.GetRequiredService<IMfaElevationStore>();
         var apiKeys = app.Services.GetRequiredService<IApiKeyService>();
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();

         await memberships.AssignRoleToSubjectAsync("alice", "Admin", "acme");
         await elevations.GrantElevationAsync("alice", TimeSpan.FromMinutes(30), tenantId: "acme", sessionId: null);

         var restrictedKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "alice",
            TenantId = "acme",
            Scopes = [],
            PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString()
         })).Success.PlaintextKey;

         using (var escalateReq = new HttpRequestMessage(HttpMethod.Get, "/admin/root"))
         {
            escalateReq.Headers.Add("X-Api-Key", restrictedKey);
            var resp = await client.SendAsync(escalateReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var mfaReq = new HttpRequestMessage(HttpMethod.Get, "/mfa/orders"))
         {
            mfaReq.Headers.Add("X-Api-Key", restrictedKey);
            var resp = await client.SendAsync(mfaReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         await memberships.AssignRoleToSubjectAsync("bob", "Reader", "acme");

         var bobJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "bob",
            TenantId = "acme",
            Scopes = ["orders:read", "admin:root"],
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         await memberships.RevokeRoleFromSubjectAsync("bob", "Reader", "acme");

         using (var revokedReq = new HttpRequestMessage(HttpMethod.Get, "/admin/root"))
         {
            revokedReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bobJwt);
            var resp = await client.SendAsync(revokedReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task AspNetCoreMalformedPermissionMaskFailsClosedUnderPermissionCheckModeNone()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "non", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      app.MapGet("/non-admin-only", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();

         var malformedAdminJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "admin-user",
            TenantId = "acme",
            Roles = ["Admin"],
            PermissionMask = "m1.NOT_VALID!!!",
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using var req = new HttpRequestMessage(HttpMethod.Get, "/non-admin-only");
         req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", malformedAdminJwt);
         var resp = await client.SendAsync(req);

         await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task AspNetCoreCookieCsrfDefaultsFailClosedValidatesRefererAndProtectsWebSocketUpgrades()
   {
      var defaultOptions = new BeskarTokenAuthOptions { SessionCookieName = "beskar_sess" };
      await Assert.That(defaultOptions.RequireOriginHeadersForCookieWrites).IsTrue();

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "csrf", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var validJwt = jwt.Issue(new JwtIssueRequest { Subject = "user-1", Lifetime = TimeSpan.FromMinutes(10) }).Success!;

      var nextCalled = false;
      var strictMiddleware = new BeskarTokenAuthenticationMiddleware(
         _ =>
         {
            nextCalled = true;
            return Task.CompletedTask;
         },
         jwt,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "beskar_sess"
         });

      var missingHeadersPost = new DefaultHttpContext();
      missingHeadersPost.Request.Method = HttpMethods.Post;
      missingHeadersPost.Request.Scheme = "https";
      missingHeadersPost.Request.Host = new HostString("app.example");
      missingHeadersPost.Request.Headers.Cookie = $"beskar_sess={validJwt}";
      missingHeadersPost.Response.Body = new MemoryStream();

      await strictMiddleware.InvokeAsync(missingHeadersPost);
      await Assert.That(nextCalled).IsFalse();
      await Assert.That(missingHeadersPost.Response.StatusCode).IsEqualTo(StatusCodes.Status403Forbidden);

      nextCalled = false;
      var crossOriginWsUpgrade = new DefaultHttpContext();
      crossOriginWsUpgrade.Request.Method = HttpMethods.Get;
      crossOriginWsUpgrade.Request.Scheme = "https";
      crossOriginWsUpgrade.Request.Host = new HostString("app.example");
      crossOriginWsUpgrade.Request.Headers["Upgrade"] = "websocket";
      crossOriginWsUpgrade.Request.Headers["Connection"] = "Upgrade";
      crossOriginWsUpgrade.Request.Headers["Origin"] = "https://evil.example";
      crossOriginWsUpgrade.Request.Headers.Cookie = $"beskar_sess={validJwt}";
      crossOriginWsUpgrade.Response.Body = new MemoryStream();

      await strictMiddleware.InvokeAsync(crossOriginWsUpgrade);
      await Assert.That(nextCalled).IsFalse();
      await Assert.That(crossOriginWsUpgrade.Response.StatusCode).IsEqualTo(StatusCodes.Status403Forbidden);

      nextCalled = false;
      var sameOriginWsUpgrade = new DefaultHttpContext();
      sameOriginWsUpgrade.Request.Method = HttpMethods.Get;
      sameOriginWsUpgrade.Request.Scheme = "https";
      sameOriginWsUpgrade.Request.Host = new HostString("app.example");
      sameOriginWsUpgrade.Request.Headers["Upgrade"] = "websocket";
      sameOriginWsUpgrade.Request.Headers["Connection"] = "Upgrade";
      sameOriginWsUpgrade.Request.Headers["Origin"] = "https://app.example";
      sameOriginWsUpgrade.Request.Headers.Cookie = $"beskar_sess={validJwt}";
      sameOriginWsUpgrade.Response.Body = new MemoryStream();

      await strictMiddleware.InvokeAsync(sameOriginWsUpgrade);
      await Assert.That(nextCalled).IsTrue();

      nextCalled = false;
      var relaxedMiddleware = new BeskarTokenAuthenticationMiddleware(
         _ =>
         {
            nextCalled = true;
            return Task.CompletedTask;
         },
         jwt,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "beskar_sess",
            RequireOriginHeadersForCookieWrites = false
         });

      var evilRefererPost = new DefaultHttpContext();
      evilRefererPost.Request.Method = HttpMethods.Post;
      evilRefererPost.Request.Scheme = "https";
      evilRefererPost.Request.Host = new HostString("app.example");
      evilRefererPost.Request.Headers.Referer = "https://evil.example/form";
      evilRefererPost.Request.Headers.Cookie = $"beskar_sess={validJwt}";
      evilRefererPost.Response.Body = new MemoryStream();

      await relaxedMiddleware.InvokeAsync(evilRefererPost);
      await Assert.That(nextCalled).IsFalse();
      await Assert.That(evilRefererPost.Response.StatusCode).IsEqualTo(StatusCodes.Status403Forbidden);
   }

   [Test]
   public async Task AspNetCoreMiddlewareSupportsScopedApiKeyServicePreservesUpdateLastUsedAuditsBearerApiKeysAndRequiresAuthTime()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "scp", clock);
      var sharedApiKeyStore = new InMemoryApiKeyStore();
      var auditSink = new CapturingTokenAuditSink();

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");
      builder.WebHost.UseDefaultServiceProvider(static o =>
      {
         o.ValidateScopes = true;
         o.ValidateOnBuild = true;
      });

      var seenScopedMarkerIds = new HashSet<Guid>();
      var markerGate = new Lock();

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddSingleton<ITokenAuditSink>(auditSink);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddSingleton<IApiKeyStore>(sharedApiKeyStore);
      builder.Services.AddScoped<ScopedRequestMarker>();
      builder.Services.AddScoped<IApiKeyService>(sp =>
      {
         var marker = sp.GetRequiredService<ScopedRequestMarker>();

         lock (markerGate)
         {
            seenScopedMarkerIds.Add(marker.InstanceId);
         }

         return new ApiKeyService(
            sp.GetRequiredService<IApiKeyStore>(),
            sp.GetRequiredService<ISymmetricTokenKeyProvider>(),
            sp.GetService<ITokenRevocationProvider>(),
            sp.GetService<ITokenAuditSink>(),
            sp.GetService<TimeProvider>());
      });
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         ApiKeyValidation = new ApiKeyValidationRequest { UpdateLastUsed = false }
      });

      app.MapGet("/ping", static (HttpContext ctx) => Results.Text(ctx.GetBeskarAuthContext().SubjectId))
         .RequirePermissions(TestApiPermissionMask.OrdersRead);

      app.MapPost("/mfa-only", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.AdminRoot, requireMfa: true, maxMfaAge: TimeSpan.FromMinutes(10));

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         string createdKey;
         string createdPublicId;

         using (var scope = app.Services.CreateScope())
         {
            var apiKeys = scope.ServiceProvider.GetRequiredService<IApiKeyService>();
            var created = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
            {
               OwnerId = "svc-scoped",
               TenantId = "acme",
               Scopes = ["orders:read"]
            })).Success;
            createdKey = created.PlaintextKey;
            createdPublicId = created.Record.PublicId;
         }

         using (var keyReq = new HttpRequestMessage(HttpMethod.Get, "/ping"))
         {
            keyReq.Headers.Add("X-Api-Key", createdKey);
            var resp = await client.SendAsync(keyReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         using (var keyReq2 = new HttpRequestMessage(HttpMethod.Get, "/ping"))
         {
            keyReq2.Headers.Add("X-Api-Key", createdKey);
            var resp2 = await client.SendAsync(keyReq2);
            await Assert.That(resp2.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         await Assert.That(seenScopedMarkerIds.Count).IsGreaterThanOrEqualTo(3);

         var recordAfter = await sharedApiKeyStore.FindByPublicIdAsync(createdPublicId);
         await Assert.That(recordAfter!.LastUsedAtUtc).IsNull();

         using (var badBearerKeyReq = new HttpRequestMessage(HttpMethod.Get, "/ping"))
         {
            badBearerKeyReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "bsk_live_0000000000000000000000000000");
            var resp = await client.SendAsync(badBearerKeyReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
         }

         await Assert.That(auditSink.Snapshot().Any(static e => e.Action == TokenAuditAction.ApiKeyValidationFailed)).IsTrue();

         var jwt = app.Services.GetRequiredService<IJwtTokenService>();
         var noAuthTimeMfaJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "admin-no-authtime",
            TenantId = "acme",
            PermissionMask = TestApiPermissionMask.AdminRoot.ToCompactString(),
            AuthMethods = ["pwd", "mfa"],
            AuthTimeUtc = null,
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using (var mfaReq = new HttpRequestMessage(HttpMethod.Post, "/mfa-only"))
         {
            mfaReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", noAuthTimeMfaJwt);
            var resp = await client.SendAsync(mfaReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await resp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("MfaRequired", StringComparison.Ordinal)).IsTrue();
         }
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task PipelinesEnforceApiKeyCeilingRoleRevocationMonotonicityMalformedNoneAndStrippedPrmAttenuation()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pip", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym, timeProvider: clock);
      var auth = new CompositePipelineTokenAuthenticator(jwt, paseto, apiKeys, clock);

      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(TestApiPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<TestApiPermissionMask>(clock);
      var elevations = new InMemoryMfaElevationStore(clock);
      var engine = new PermissionPolicyEngine<TestApiPermissionMask>(TestApiPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<TestApiPermissionMask>(engine, roleStore, memberships, overrides, elevations);

      await memberships.AssignRoleToSubjectAsync("alice", "Admin", "acme");
      await elevations.GrantElevationAsync("alice", TimeSpan.FromMinutes(30), tenantId: "acme", sessionId: null);

      var restrictedKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "alice",
         TenantId = "acme",
         Scopes = [],
         PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString()
      })).Success.PlaintextKey;

      await Assert.That(auth.TryAuthenticate(restrictedKey.AsSpan(), out var keyPrincipal)).IsTrue();

      var keyAdmin = await evaluator.EvaluateAsync(keyPrincipal!, TestApiPermissionMask.AdminRoot, targetTenantId: "acme");
      var keyMfa = await evaluator.EvaluateAsync(keyPrincipal!, TestApiPermissionMask.OrdersRead, targetTenantId: "acme", requireMfa: true);
      var keyRead = await evaluator.EvaluateAsync(keyPrincipal!, TestApiPermissionMask.OrdersRead, targetTenantId: "acme");

      await Assert.That(keyAdmin.IsAllowed).IsFalse();
      await Assert.That(keyMfa.IsAllowed).IsFalse();
      await Assert.That(keyRead.IsAllowed).IsTrue();

      var strippedPrmJwt = jwt.Issue(new JwtIssueRequest
      {
         Subject = "admin-stripped",
         TenantId = "acme",
         Roles = ["Admin"],
         Scopes = ["prm:invalid"],
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      await Assert.That(auth.TryAuthenticate(strippedPrmJwt.AsSpan(), out var strippedPrincipal)).IsTrue();
      var strippedAdminRes = engine.Evaluate(strippedPrincipal!, roleStore, TestApiPermissionMask.AdminRoot);
      await Assert.That(strippedAdminRes.IsAllowed).IsFalse();

      var malformedPrincipal = new PipelinePrincipal(
         "admin-malformed",
         "Admin",
         "acme",
         ["Admin"],
         ["prm:NOT_VALID"],
         clock.GetUtcNow().AddMinutes(10));

      var malformedNoneSync = engine.Evaluate(malformedPrincipal, roleStore, TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);
      var malformedNoneScoped = await evaluator.EvaluateAsync(malformedPrincipal, TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);

      await Assert.That(malformedNoneSync.IsAllowed).IsFalse();
      await Assert.That(malformedNoneScoped.IsAllowed).IsFalse();

      var scopeOnlyPrincipal = new PipelinePrincipal(
         "bob",
         "Bob",
         "acme",
         [],
         ["admin:root"],
         clock.GetUtcNow().AddMinutes(10));

      var defaultScopeOnly = engine.Evaluate(scopeOnlyPrincipal, roleStore, TestApiPermissionMask.AdminRoot);
      await Assert.That(defaultScopeOnly.IsAllowed).IsFalse();

      var nullScopePrincipal = new PipelinePrincipal(
         "charlie",
         "Charlie",
         "acme",
         [],
         [null!, "orders:read"],
         clock.GetUtcNow().AddMinutes(10));

      var issuedWithNullScope = auth.IssueToken(nullScopePrincipal);
      await Assert.That(string.IsNullOrEmpty(issuedWithNullScope)).IsFalse();

      var emptyPrmPrincipal = new PipelinePrincipal(
         "charlie",
         "Charlie",
         "acme",
         [],
         ["prm:"],
         clock.GetUtcNow().AddMinutes(10));

      var emptyPrmThrew = false;

      try
      {
         _ = auth.IssueToken(emptyPrmPrincipal);
      }
      catch (ArgumentException)
      {
         emptyPrmThrew = true;
      }

      await Assert.That(emptyPrmThrew).IsTrue();
   }

   [Test]
   public async Task AuditSinkSuppressesExecutionContextSanitizesLongResourcesValidatesOptionsAndElevatesRecoverySeverity()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      var badOptsThrew = false;

      try
      {
         using var _ = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
         {
            Category = new string('c', 129)
         });
      }
      catch (ArgumentException)
      {
         badOptsThrew = true;
      }

      await Assert.That(badOptsThrew).IsTrue();

      string leakedTraceId;
      BeskarTokensAuditSink sink;

      using (var activity = new Activity("first-http-request"))
      {
         activity.Start();
         leakedTraceId = activity.TraceId.ToString();
         sink = new BeskarTokensAuditSink(recorder);
      }

      await using (sink)
      {
         var now = new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero);
         var hugePath = "/" + new string('a', 300) + "\r\ninjected";

         sink.OnEvaluated(new PermissionAuditEvent(
            now,
            "user-1",
            "tenant-1",
            hugePath,
            "GET",
            false,
            PermissionDenyReason.MissingPermissions,
            "admin:root",
            "admin:root"));

         sink.Record(new TokenAuditEvent(
            now,
            TokenAuditAction.RecoveryCodeConsumed,
            TokenFormat.Totp,
            "user-1",
            "tenant-1",
            null,
            null,
            true));

         await sink.FlushAsync();
      }

      var records = memorySink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(2);

      for (var i = 0; i < records.Count; i++)
      {
         await Assert.That(records[i].TraceId).IsNotEqualTo(leakedTraceId);
      }

      var permRecord = records.Single(static r => r.EventCode == "auth.permission.denied");
      await Assert.That(permRecord.TargetId!.Length).IsLessThanOrEqualTo(128);
      await Assert.That(permRecord.TargetId!.Contains('\r', StringComparison.Ordinal)).IsFalse();
      await Assert.That(permRecord.TargetId!.Contains('\n', StringComparison.Ordinal)).IsFalse();
      await Assert.That(permRecord.Message!.Length).IsLessThanOrEqualTo(1024);

      var recoveryRecord = records.Single(static r => r.EventCode.Contains("RecoveryCodeConsumed", StringComparison.Ordinal));
      await Assert.That(recoveryRecord.Severity).IsEqualTo(AuditSeverity.Warning);
   }

   [Test]
   public async Task AuditSinkDisposeAsyncCancelsStalledRecorderWithinBoundedTimeout()
   {
      var blockingSink = new BlockingAuditSink();
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddSink(blockingSink);
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();

      var sink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         ShutdownDrainTimeout = TimeSpan.FromMilliseconds(150)
      });

      try
      {
         sink.Record(new TokenAuditEvent(
            new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero),
            TokenAuditAction.TokenRevoked,
            TokenFormat.Jwt,
            "u1",
            "t1",
            "jti-1",
            null,
            true));

         await blockingSink.WaitUntilEnteredAsync(TimeSpan.FromSeconds(5));
         await sink.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
      }
      finally
      {
         blockingSink.Release();
      }
   }

   [Test]
   public async Task SecretsProvidersEnforceExpiryKeyNameCapCanonicalVersionsDisposedHandlingAndKeyNotFound()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var symRing = new InMemoryKeyRing(clock);
      symRing.CreateKey("exp-sym", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning, lifetime: TimeSpan.FromMinutes(5));
      symRing.CreateKey("pep-key", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("ec-key", SigningAlgorithm.EcdsaP384Sha384);

      var longSymThrew = false;

      try
      {
         _ = new SecretsSymmetricTokenKeyProvider(symRing, new string('k', 120), timeProvider: clock);
      }
      catch (ArgumentException)
      {
         longSymThrew = true;
      }

      var longAsymThrew = false;

      try
      {
         _ = new SecretsAsymmetricTokenKeyProvider(asymRing, new string('k', 120));
      }
      catch (ArgumentException)
      {
         longAsymThrew = true;
      }

      await Assert.That(longSymThrew).IsTrue();
      await Assert.That(longAsymThrew).IsTrue();
      await Assert.That(SecretsSymmetricTokenKeyProvider.TryParseKeyId("exp-sym:v01".AsSpan(), out _, out _)).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(10));

      var symProvider = new SecretsSymmetricTokenKeyProvider(symRing, "exp-sym", timeProvider: clock);
      var buf = new byte[32];
      var expExport = symProvider.TryExportKey("exp-sym:v1".AsSpan(), buf, out _);

      await Assert.That(expExport.Failed).IsTrue();
      await Assert.That(expExport.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
      await Assert.That(buf.All(static b => b == 0)).IsTrue();

      var diServices = new ServiceCollection();
      diServices.AddSingleton<TimeProvider>(clock);
      diServices.AddSingleton<IKeyRing>(symRing);
      diServices.AddBeskarTokens();
      diServices.UseBeskarSecretsSymmetricKeys("exp-sym");
      await using var diProvider = diServices.BuildServiceProvider();
      var diSym = diProvider.GetRequiredService<ISymmetricTokenKeyProvider>();
      var diExpExport = diSym.TryExportKey("exp-sym:v1".AsSpan(), buf, out _);
      await Assert.That(diExpExport.Failed).IsTrue();
      await Assert.That(diExpExport.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      var asymProvider = new SecretsAsymmetricTokenKeyProvider(asymRing, "ec-key");
      var missingV999 = asymProvider.TryVerifyPasetoV3Public("ec-key:v999".AsSpan(), "msg"u8, [], [], new byte[96]);
      await Assert.That(missingV999.Failed).IsTrue();
      await Assert.That(missingV999.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      var sigBuf = new byte[96];
      var wrongKidSign = asymProvider.TrySignJwt(JwtAlgorithm.ES384, "data"u8, sigBuf, out _, requestedKeyId: "ec-key:v999");
      await Assert.That(wrongKidSign.Failed).IsTrue();
      await Assert.That(wrongKidSign.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      var pepperProvider = new SecretsPasswordPepperProvider(symRing, "pep-key");

      symRing.Dispose();
      asymRing.Dispose();

      var disposedSym = symProvider.TryExportActiveKey(buf, out _, out _);
      var disposedPepper = pepperProvider.TryExportActivePepper(buf, out _, out _);
      var disposedAsym = asymProvider.TrySignJwt(JwtAlgorithm.ES384, "data"u8, sigBuf, out _);

      await Assert.That(disposedSym.Failed).IsTrue();
      await Assert.That(disposedSym.Error.Code).IsEqualTo(TokenErrorCode.Disposed);
      await Assert.That(disposedPepper.Failed).IsTrue();
      await Assert.That(disposedPepper.Error.Code).IsEqualTo(TokenErrorCode.Disposed);
      await Assert.That(disposedAsym.Failed).IsTrue();
      await Assert.That(disposedAsym.Error.Code).IsEqualTo(TokenErrorCode.Disposed);
   }

   [Test]
   public async Task SecretsAsymmetricProviderRejectsExpiredKeysInJwtAndPasetoAndSymmetricPepperZeroBuffersOnThrow()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("ec-exp", SigningAlgorithm.EcdsaP384Sha384, lifetime: TimeSpan.FromMinutes(5));

      var diServices = new ServiceCollection();
      diServices.AddSingleton<TimeProvider>(clock);
      diServices.AddSingleton(asymRing);
      diServices.AddBeskarTokens();
      diServices.UseBeskarSecretsAsymmetricKeys("ec-exp");
      await using var diProvider = diServices.BuildServiceProvider();

      var asymProvider = diProvider.GetRequiredService<IAsymmetricTokenKeyProvider>();
      var jwt = new JwtTokenService(asymmetricKeyProvider: asymProvider, timeProvider: clock);
      var paseto = new PasetoTokenService(asymmetricKeyProvider: asymProvider, timeProvider: clock);

      var jwtToken = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES384,
         Subject = "user-ec",
         Lifetime = TimeSpan.FromMinutes(30)
      }).Success!;

      var pasetoToken = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "user-ec",
         Lifetime = TimeSpan.FromMinutes(30),
         EmbedKeyIdInFooter = true
      }).Success!;

      var pasetoNoFooter = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "user-ec",
         Lifetime = TimeSpan.FromMinutes(30),
         EmbedKeyIdInFooter = false
      }).Success!;

      var rawSig = new byte[96];
      var signedRaw = asymProvider.TrySignJwt(JwtAlgorithm.ES384, "payload"u8, rawSig, out var sigLen);
      await Assert.That(signedRaw.Failed).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(10));

      var jwtExpired = jwt.Validate(jwtToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES384] });
      var jwtKeylessExpired = asymProvider.TryVerifyJwt(JwtAlgorithm.ES384, ReadOnlySpan<char>.Empty, "payload"u8, rawSig.AsSpan(0, sigLen));
      var pasetoExpired = paseto.Validate(pasetoToken.AsSpan());
      var pasetoNoFooterExpired = paseto.Validate(pasetoNoFooter.AsSpan());

      await Assert.That(jwtExpired.Failed).IsTrue();
      await Assert.That(jwtExpired.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
      await Assert.That(jwtKeylessExpired.Failed).IsTrue();
      await Assert.That(pasetoExpired.Failed).IsTrue();
      await Assert.That(pasetoExpired.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
      await Assert.That(pasetoNoFooterExpired.Failed).IsTrue();

      var throwingRing = new ThrowingPartialWriteKeyRing();
      var symProv = new SecretsSymmetricTokenKeyProvider(throwingRing, "sym", timeProvider: clock);
      var pepProv = new SecretsPasswordPepperProvider(throwingRing, "pep");

      var symBuf1 = new byte[32];
      var symBuf2 = new byte[32];
      var pepBuf1 = new byte[32];
      var pepBuf2 = new byte[32];

      try
      {
         symProv.TryExportActiveKey(symBuf1, out _, out _);
      }
      catch (InvalidOperationException)
      {
      }

      try
      {
         symProv.TryExportKey("sym:v1".AsSpan(), symBuf2, out _);
      }
      catch (InvalidOperationException)
      {
      }

      try
      {
         pepProv.TryExportActivePepper(pepBuf1, out _, out _);
      }
      catch (InvalidOperationException)
      {
      }

      try
      {
         pepProv.TryExportPepper("pep:v1".AsSpan(), pepBuf2, out _);
      }
      catch (InvalidOperationException)
      {
      }

      await Assert.That(symBuf1.All(static b => b == 0)).IsTrue();
      await Assert.That(symBuf2.All(static b => b == 0)).IsTrue();
      await Assert.That(pepBuf1.All(static b => b == 0)).IsTrue();
      await Assert.That(pepBuf2.All(static b => b == 0)).IsTrue();
   }

   [Test]
   public async Task PipelineAuthenticatorRejectsIssuingTokensFromApiKeyPrincipalsAndAvoidsSyncContextDeadlock()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pip", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);
      var backingStore = new InMemoryApiKeyStore();
      var apiKeys = new ApiKeyService(backingStore, sym, timeProvider: clock);
      var created = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "alice",
         TenantId = "acme",
         Scopes = ["orders:read"]
      })).Success;

      var asyncStore = new InterceptingApiKeyStore
      {
         OnFindByPublicIdAsync = async id =>
         {
            await Task.Yield();
            return await backingStore.FindByPublicIdAsync(id);
         }
      };
      await asyncStore.StoreAsync(created.Record);

      var asyncApiKeys = new ApiKeyService(asyncStore, sym, timeProvider: clock);
      var auth = new CompositePipelineTokenAuthenticator(jwt, paseto, asyncApiKeys, clock);

      PipelinePrincipal? keyPrincipal = null;
      var syncCtx = new SingleThreadSynchronizationContext();
      syncCtx.RunOnDedicatedThread(() =>
      {
         var ok = auth.TryAuthenticate(created.PlaintextKey.AsSpan(), out keyPrincipal);

         if (!ok)
         {
            throw new InvalidOperationException("Expected API key authentication to succeed.");
         }
      }, TimeSpan.FromSeconds(5));

      await Assert.That(keyPrincipal).IsNotNull();

      var issueFromApiKeyThrew = false;

      try
      {
         _ = auth.IssueToken(keyPrincipal!);
      }
      catch (ArgumentException)
      {
         issueFromApiKeyThrew = true;
      }

      await Assert.That(issueFromApiKeyThrew).IsTrue();
   }

   [Test]
   public async Task AuditSinkDisposeAsyncBoundsNonCancellableSinkSanitizesSurrogatesAndDiOverridesOptions()
   {
      var nonCancellableSink = new NonCancellableBlockingAuditSink();
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddSink(nonCancellableSink);
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();

      var sink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         ShutdownDrainTimeout = TimeSpan.FromMilliseconds(100)
      });

      try
      {
         sink.Record(new TokenAuditEvent(
            new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero),
            TokenAuditAction.TokenRevoked,
            TokenFormat.Jwt,
            "u1",
            "t1",
            "jti-1",
            null,
            true));

         await nonCancellableSink.WaitUntilEnteredAsync(TimeSpan.FromSeconds(5));
         await sink.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
      }
      finally
      {
         nonCancellableSink.Release();
      }

      var memServices = new ServiceCollection();
      memServices.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      memServices.AddBeskarTokensAudit();
      memServices.AddBeskarTokensAudit(new TokenAuditOptions { AuditAllowedPermissions = true });

      await using var memProvider = memServices.BuildServiceProvider();
      var auditSink = memProvider.GetRequiredService<BeskarTokensAuditSink>();
      var memSink = memProvider.GetRequiredService<InMemoryAuditSink>();

      auditSink.OnEvaluated(new PermissionAuditEvent(
         new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero),
         "user-\uD800-bad",
         "tenant-1",
         "/items/\uDC00",
         "GET",
         true,
         PermissionDenyReason.None,
         "orders:read",
         string.Empty));

      await auditSink.FlushAsync();

      var records = memSink.Snapshot();
      await Assert.That(records.Count).IsEqualTo(1);
      await Assert.That(records[0].ActorId!.Contains('\uD800', StringComparison.Ordinal)).IsFalse();
      await Assert.That(records[0].TargetId!.Contains('\uDC00', StringComparison.Ordinal)).IsFalse();
   }

   [Test]
   public async Task AspNetCoreAndPipelineMalformedMasksEmitAuditEventsWhitespaceJtiDoesNotThrowAndScopeOnlyApiKeysEvaluateConsistently()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var observer = new CapturingTokensPermissionAuditObserver();
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "aud", clock);

      var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(TestApiPermissionCatalog.Instance);
      var engine = new PermissionPolicyEngine<TestApiPermissionMask>(TestApiPermissionCatalog.Instance, clock, observer);
      var evaluator = new ScopedPermissionEvaluator<TestApiPermissionMask>(engine, roleStore);

      var malformedPrincipal = new PipelinePrincipal(
         "admin-malformed",
         "Admin",
         "acme",
         ["Admin"],
         ["prm:NOT_VALID"],
         clock.GetUtcNow().AddMinutes(10));

      var syncRes = engine.Evaluate(malformedPrincipal, roleStore, TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);
      var asyncRes = await evaluator.EvaluateAsync(malformedPrincipal, TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);

      await Assert.That(syncRes.IsAllowed).IsFalse();
      await Assert.That(syncRes.EvaluatedAtUtc).IsEqualTo(clock.GetUtcNow());
      await Assert.That(asyncRes.IsAllowed).IsFalse();
      await Assert.That(asyncRes.EvaluatedAtUtc).IsEqualTo(clock.GetUtcNow());
      await Assert.That(observer.Snapshot().Count).IsEqualTo(2);

      var anonRes = await evaluator.EvaluateAsync(PipelinePrincipal.Anonymous, TestApiPermissionMask.OrdersRead);
      await Assert.That(anonRes.DenyReason).IsEqualTo(PermissionDenyReason.Unauthenticated);

      var apiKeyStore = new InMemoryApiKeyStore();
      var apiKeySvc = new ApiKeyService(apiKeyStore, symTemplate, timeProvider: clock);
      var scopeOnlyKey = (await apiKeySvc.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-reader",
         TenantId = "acme",
         Scopes = ["orders:read"]
      })).Success.PlaintextKey;

      var auth = new CompositePipelineTokenAuthenticator(apiKeyService: apiKeySvc, timeProvider: clock);
      await Assert.That(auth.TryAuthenticate(scopeOnlyKey.AsSpan(), out var scopeKeyPrincipal)).IsTrue();
      var scopeKeyEval = await evaluator.EvaluateAsync(
         scopeKeyPrincipal!,
         TestApiPermissionMask.OrdersRead,
         attenuateByTokenScopes: false);
      await Assert.That(scopeKeyEval.IsAllowed).IsTrue();

      var httpObserver = new CapturingTokensPermissionAuditObserver();
      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddSingleton<IPermissionAuditObserver>(httpObserver);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      app.MapGet("/none-check", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);
      app.MapGet("/mfa-check", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.OrdersRead, requireMfa: true);

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();

         var malformedJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "user-malformed",
            TenantId = "acme",
            Roles = ["Admin"],
            PermissionMask = "m1.INVALID!!!",
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using (var req = new HttpRequestMessage(HttpMethod.Get, "/none-check"))
         {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", malformedJwt);
            var resp = await client.SendAsync(req);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         await Assert.That(httpObserver.Snapshot().Any(static e => e.SubjectId == "user-malformed" && !e.IsAllowed)).IsTrue();

         var whitespaceJtiJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "user-ws-jti",
            TenantId = "acme",
            TokenId = "   ",
            PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString(),
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using (var req = new HttpRequestMessage(HttpMethod.Get, "/mfa-check"))
         {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", whitespaceJtiJwt);
            var resp = await client.SendAsync(req);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await resp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("MfaRequired", StringComparison.Ordinal)).IsTrue();
         }

         var badTenantJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "user-bad-tid",
            TenantId = "bad\ttenant",
            PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString(),
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using (var req = new HttpRequestMessage(HttpMethod.Get, "/mfa-check"))
         {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", badTenantJwt);
            var resp = await client.SendAsync(req);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await resp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("TenantMismatch", StringComparison.Ordinal)).IsTrue();
         }
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task AuthenticatingScopelessApiKeyDoesNotAffectScopelessJwtPrincipals()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "scp-iso", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);
      var apiKeyStore = new InMemoryApiKeyStore();
      var apiKeys = new ApiKeyService(apiKeyStore, sym, timeProvider: clock);
      var auth = new CompositePipelineTokenAuthenticator(jwt, paseto, apiKeys, clock);

      var scopelessApiKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:empty",
         TenantId = "acme",
         Scopes = []
      })).Success.PlaintextKey;

      await Assert.That(auth.TryAuthenticate(scopelessApiKey.AsSpan(), out var apiKeyPrincipal)).IsTrue();
      await Assert.That(apiKeyPrincipal).IsNotNull();

      var apiKeyIssueThrew = false;

      try
      {
         _ = auth.IssueToken(apiKeyPrincipal!);
      }
      catch (ArgumentException)
      {
         apiKeyIssueThrew = true;
      }

      await Assert.That(apiKeyIssueThrew).IsTrue();

      var adminJwt = jwt.Issue(new JwtIssueRequest
      {
         Subject = "user:admin",
         TenantId = "acme",
         Roles = ["Admin"],
         Scopes = [],
         Lifetime = TimeSpan.FromMinutes(15)
      }).Success!;

      await Assert.That(auth.TryAuthenticate(adminJwt.AsSpan(), out var jwtPrincipal)).IsTrue();
      await Assert.That(jwtPrincipal).IsNotNull();

      var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(TestApiPermissionCatalog.Instance);
      roleStore.SetRole("Admin", TestApiPermissionMask.AdminRoot, "acme");
      var engine = new PermissionPolicyEngine<TestApiPermissionMask>(TestApiPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<TestApiPermissionMask>(engine, roleStore);

      var allowCheck = await evaluator.EvaluateAsync(jwtPrincipal!, TestApiPermissionMask.AdminRoot);
      var noneCheck = await evaluator.EvaluateAsync(jwtPrincipal!, TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);
      var syncNoneCheck = engine.Evaluate(jwtPrincipal!, roleStore, TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.None);
      var reissued = auth.IssueToken(jwtPrincipal!);

      await Assert.That(allowCheck.IsAllowed).IsTrue();
      await Assert.That(noneCheck.IsAllowed).IsFalse();
      await Assert.That(syncNoneCheck.IsAllowed).IsFalse();
      await Assert.That(string.IsNullOrEmpty(reissued)).IsFalse();
   }

   [Test]
   public async Task PipelinesRevocationBridgeRetainsRevocationsAcrossClockSkewWindow()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "rev-skew", clock);
      var innerStore = new InMemoryTokenRevocationStore(clock);
      var bridge = new PipelinesRevocationBridge(innerStore);
      var jwt = new JwtTokenService(sym, revocationProvider: bridge, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, revocationProvider: bridge, timeProvider: clock);

      var jwtTok = jwt.Issue(new JwtIssueRequest
      {
         Subject = "user:1",
         TokenId = "jti-skew-1",
         Lifetime = TimeSpan.FromMinutes(1)
      }).Success!;

      var pasetoTok = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user:1",
         TokenId = "jti-skew-2",
         Lifetime = TimeSpan.FromSeconds(60.5)
      }).Success!;

      bridge.Revoke("jti-skew-1", clock.GetUtcNow().AddMinutes(1));
      await bridge.RevokeAndBroadcastAsync("jti-skew-2", clock.GetUtcNow().AddSeconds(60.5));

      clock.Advance(TimeSpan.FromSeconds(75));

      var jwtRes = jwt.Validate(jwtTok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      var pasetoRes = paseto.Validate(pasetoTok.AsSpan());

      await Assert.That(jwtRes.Failed).IsTrue();
      await Assert.That(jwtRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That(pasetoRes.Failed).IsTrue();
      await Assert.That(pasetoRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
   }

   [Test]
   public async Task AspNetCoreUnresolvedTargetTenantFailsClosedAndMalformedTenantAuditsConsistently()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var observer = new CapturingTokensPermissionAuditObserver();
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "tid-fc", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddSingleton<IPermissionAuditObserver>(observer);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      app.MapGet("/tenant-data", static () => Results.Text("secret"))
         .RequirePermissions(
            TestApiPermissionMask.OrdersRead,
            targetTenantResolver: static ctx => ctx.Request.Headers["X-Tenant-Id"].FirstOrDefault());

      app.MapGet("/open-data", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.OrdersRead);

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();

         var validJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "user:tenant",
            TenantId = "acme",
            PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString(),
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using (var missingHeaderReq = new HttpRequestMessage(HttpMethod.Get, "/tenant-data"))
         {
            missingHeaderReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validJwt);
            var resp = await client.SendAsync(missingHeaderReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var emptyHeaderReq = new HttpRequestMessage(HttpMethod.Get, "/tenant-data"))
         {
            emptyHeaderReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validJwt);
            emptyHeaderReq.Headers.Add("X-Tenant-Id", string.Empty);
            var resp = await client.SendAsync(emptyHeaderReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var matchingHeaderReq = new HttpRequestMessage(HttpMethod.Get, "/tenant-data"))
         {
            matchingHeaderReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validJwt);
            matchingHeaderReq.Headers.Add("X-Tenant-Id", "acme");
            var resp = await client.SendAsync(matchingHeaderReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         var malformedTenantJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "user:bad-tid",
            TenantId = "bad\ttenant",
            PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString(),
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using (var badTidReq = new HttpRequestMessage(HttpMethod.Get, "/open-data"))
         {
            badTidReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", malformedTenantJwt);
            var resp = await client.SendAsync(badTidReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         var auditEvents = observer.Snapshot();
         await Assert.That(auditEvents.Any(static e => e.SubjectId == "user:bad-tid" && e.DenyReason == PermissionDenyReason.TenantMismatch)).IsTrue();
         await Assert.That(auditEvents.Count(static e => e.SubjectId == "user:tenant" && e.DenyReason == PermissionDenyReason.TenantMismatch)).IsEqualTo(2);

         var evaluator = app.Services.GetRequiredService<IScopedPermissionEvaluator<TestApiPermissionMask>>();
         var auth = new CompositePipelineTokenAuthenticator(jwt, timeProvider: clock);
         await Assert.That(auth.TryAuthenticate(malformedTenantJwt.AsSpan(), out var badPrincipal)).IsTrue();

         var pipeEval = await evaluator.EvaluateAsync(badPrincipal!, TestApiPermissionMask.OrdersRead);
         await Assert.That(pipeEval.IsAllowed).IsFalse();
         await Assert.That(pipeEval.DenyReason).IsEqualTo(PermissionDenyReason.TenantMismatch);
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task PipelinePermissionBridgeEnforcesApiKeyCeilingForMaskOnlyAndZeroScopeKeysAndRejectsMalformedTenantIds()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pipe-ceil", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym, timeProvider: clock);
      var auth = new CompositePipelineTokenAuthenticator(jwtService: jwt, apiKeyService: apiKeys, timeProvider: clock);
      var catalog = TestApiPermissionCatalog.Instance;
      var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(catalog);
      var engine = new PermissionPolicyEngine<TestApiPermissionMask>(catalog, clock);

      var maskOnlyKeyRes = await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:mask-only",
         TenantId = "acme",
         PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString()
      });

      var zeroScopeKeyRes = await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:zero-scope",
         TenantId = "acme"
      });

      var mixedKeyRes = await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:mixed",
         TenantId = "acme",
         PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString(),
         Scopes = ["orders:read", "orders:write"]
      });

      if (!maskOnlyKeyRes.HasValue || !zeroScopeKeyRes.HasValue || !mixedKeyRes.HasValue)
      {
         throw new InvalidOperationException("Failed to create test API keys.");
      }

      await Assert.That(auth.TryAuthenticate(maskOnlyKeyRes.Success.PlaintextKey.AsSpan(), out var maskOnlyPrincipal)).IsTrue();
      await Assert.That(auth.TryAuthenticate(zeroScopeKeyRes.Success.PlaintextKey.AsSpan(), out var zeroScopePrincipal)).IsTrue();
      await Assert.That(auth.TryAuthenticate(mixedKeyRes.Success.PlaintextKey.AsSpan(), out var mixedPrincipal)).IsTrue();

      if (maskOnlyPrincipal is null || zeroScopePrincipal is null || mixedPrincipal is null)
      {
         throw new InvalidOperationException("Expected authenticated API key principals.");
      }

      var maskOnlyCtx = PipelinePermissionBridge.ToPermissionContext(
         maskOnlyPrincipal,
         catalog,
         roleStore,
         directGrants: TestApiPermissionMask.AdminRoot);

      var maskOnlyRead = maskOnlyCtx.CreateRequest(TestApiPermissionMask.OrdersRead);
      var maskOnlyAdmin = maskOnlyCtx.CreateRequest(TestApiPermissionMask.AdminRoot);
      await Assert.That(engine.Evaluate(in maskOnlyRead).IsAllowed).IsTrue();
      await Assert.That(engine.Evaluate(in maskOnlyAdmin).IsAllowed).IsFalse();

      var zeroScopeCtx = PipelinePermissionBridge.ToPermissionContext(
         zeroScopePrincipal,
         catalog,
         roleStore,
         directGrants: TestApiPermissionMask.AdminRoot);

      var zeroScopeAdmin = zeroScopeCtx.CreateRequest(TestApiPermissionMask.AdminRoot);
      await Assert.That(engine.Evaluate(in zeroScopeAdmin).IsAllowed).IsFalse();

      var mixedCtx = PipelinePermissionBridge.ToPermissionContext(
         mixedPrincipal,
         catalog,
         roleStore,
         directGrants: TestApiPermissionMask.OrdersWrite);

      var mixedWrite = mixedCtx.CreateRequest(TestApiPermissionMask.OrdersWrite);
      await Assert.That(engine.Evaluate(in mixedWrite).IsAllowed).IsFalse();

      var malformedTenantPrincipal = new PipelinePrincipal(
         "user:malformed-tid",
         "Malformed",
         "acme\r",
         ["Admin"],
         [],
         clock.GetUtcNow().AddMinutes(10),
         "tok-bad-tid");

      var badTidCtx = PipelinePermissionBridge.ToPermissionContext(malformedTenantPrincipal, catalog, roleStore);
      await Assert.That(badTidCtx.IsAuthenticated).IsFalse();

      var badTidEval = engine.Evaluate(malformedTenantPrincipal, roleStore, TestApiPermissionMask.OrdersRead);
      await Assert.That(badTidEval.IsAllowed).IsFalse();
      await Assert.That(badTidEval.DenyReason).IsEqualTo(PermissionDenyReason.TenantMismatch);
   }

   [Test]
   public async Task RequirePermissionsFailsClosedWhenConfiguredScopeResolverReturnsEmptyAndRejectsMalformedApiKeyTenantId()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var observer = new CapturingTokensPermissionAuditObserver();
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "scope-fc", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddSingleton<IPermissionAuditObserver>(observer);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      app.MapGet("/scoped-resource", static () => Results.Text("allowed"))
         .RequirePermissions(
            TestApiPermissionMask.AdminRoot,
            scopeResolver: static ctx =>
            {
               var project = ctx.Request.Headers["X-Project-Id"].FirstOrDefault();

               if (string.IsNullOrWhiteSpace(project))
               {
                  return [];
               }

               return PermissionScope.Chain(PermissionScope.Project(project));
            });

      app.MapGet("/open-api-resource", static () => Results.Text("allowed"))
         .RequirePermissions(TestApiPermissionMask.OrdersRead);

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();
         var apiKeys = app.Services.GetRequiredService<IApiKeyService>();
         var overrides = app.Services.GetRequiredService<ISubjectPermissionOverrideStore<TestApiPermissionMask>>();

         await overrides.SetSubjectOverrideAsync(
            "user:scoped",
            TestApiPermissionMask.Empty,
            explicitDenies: TestApiPermissionMask.AdminRoot,
            tenantId: "acme",
            scope: PermissionScope.Project("alpha"));

         var userJwtRes = jwt.Issue(new JwtIssueRequest
         {
            Subject = "user:scoped",
            TenantId = "acme",
            PermissionMask = TestApiPermissionMask.AdminRoot.ToCompactString(),
            Lifetime = TimeSpan.FromMinutes(10)
         });

         if (!userJwtRes.HasValue)
         {
            throw new InvalidOperationException("Failed to issue user JWT.");
         }

         using (var unresolvedScopeReq = new HttpRequestMessage(HttpMethod.Get, "/scoped-resource"))
         {
            unresolvedScopeReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", userJwtRes.Success);
            var resp = await client.SendAsync(unresolvedScopeReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var deniedProjectReq = new HttpRequestMessage(HttpMethod.Get, "/scoped-resource"))
         {
            deniedProjectReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", userJwtRes.Success);
            deniedProjectReq.Headers.Add("X-Project-Id", "alpha");
            var resp = await client.SendAsync(deniedProjectReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var allowedProjectReq = new HttpRequestMessage(HttpMethod.Get, "/scoped-resource"))
         {
            allowedProjectReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", userJwtRes.Success);
            allowedProjectReq.Headers.Add("X-Project-Id", "beta");
            var resp = await client.SendAsync(allowedProjectReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         var malformedApiKeyRes = await apiKeys.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "svc:bad-tid",
            TenantId = "   ",
            PermissionMask = TestApiPermissionMask.OrdersRead.ToCompactString()
         });

         if (!malformedApiKeyRes.HasValue)
         {
            throw new InvalidOperationException("Failed to issue test API key.");
         }

         using (var badApiKeyReq = new HttpRequestMessage(HttpMethod.Get, "/open-api-resource"))
         {
            badApiKeyReq.Headers.Add("X-Api-Key", malformedApiKeyRes.Success.PlaintextKey);
            var resp = await client.SendAsync(badApiKeyReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         var audited = observer.Snapshot();
         await Assert.That(audited.Any(static e => e.SubjectId == "svc:bad-tid" && e.DenyReason == PermissionDenyReason.TenantMismatch)).IsTrue();
      }
      finally
      {
         await app.StopAsync();
      }
   }
}
