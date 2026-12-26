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
using Beskar.Pipelines.Contracts.Models;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.AspNetCore;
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
}
