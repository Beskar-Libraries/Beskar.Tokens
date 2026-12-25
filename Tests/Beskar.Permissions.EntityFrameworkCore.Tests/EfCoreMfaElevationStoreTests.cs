using System.Net;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Pipelines;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCoreMfaElevationStoreTests
{
   [Test]
   public async Task SqliteMfaElevationStorePersistsUpsertsIsolatesAndExpiresOnExactTick()
   {
      var start = new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      await using var sqlite = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(sqlite.Factory, clock);

      var org = PermissionScope.Organization("acme");
      var projA = PermissionScope.Project("proj-a");
      var projB = PermissionScope.Project("proj-b");

      var initial = await store.GrantElevationAsync(
         "user:alice",
         TimeSpan.FromMinutes(15),
         tenantId: "acme",
         sessionId: "sess-1",
         scope: projA,
         method: "totp");

      await Assert.That(initial.ExpiresAtUtc).IsEqualTo(start.AddMinutes(15));

      clock.Advance(TimeSpan.FromMinutes(5));

      var refreshed = await store.GrantElevationAsync(
         "user:alice",
         TimeSpan.FromMinutes(30),
         tenantId: "acme",
         sessionId: "sess-1",
         scope: projA,
         method: "recovery");

      await Assert.That(refreshed.VerifiedAtUtc).IsEqualTo(start.AddMinutes(5));
      await Assert.That(refreshed.ExpiresAtUtc).IsEqualTo(start.AddMinutes(35));
      await Assert.That(refreshed.Method).IsEqualTo("recovery");

      await store.GrantElevationAsync(
         "user:alice",
         TimeSpan.FromMinutes(30),
         tenantId: "acme",
         sessionId: "sess-1",
         scope: projB,
         method: "totp");

      var activeA = await store.GetActiveElevationAsync("user:alice", "acme", "sess-1", PermissionScope.Chain(org, projA));
      var wrongSession = await store.GetActiveElevationAsync("user:alice", "acme", "sess-2", PermissionScope.Chain(org, projA));
      var wrongTenantCase = await store.GetActiveElevationAsync("user:alice", "ACME", "sess-1", PermissionScope.Chain(org, projA));
      var wrongSubjectCase = await store.GetActiveElevationAsync("USER:ALICE", "acme", "sess-1", PermissionScope.Chain(org, projA));

      await Assert.That(activeA).IsNotNull();
      await Assert.That(activeA!.Method).IsEqualTo("recovery");
      await Assert.That(wrongSession).IsNull();
      await Assert.That(wrongTenantCase).IsNull();
      await Assert.That(wrongSubjectCase).IsNull();

      var revokedA = await store.RevokeElevationAsync("user:alice", "acme", "sess-1", projA);
      await Assert.That(revokedA).IsTrue();
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-1", PermissionScope.Chain(projA))).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-1", PermissionScope.Chain(projB))).IsNotNull();

      clock.Advance(TimeSpan.FromMinutes(30) - TimeSpan.FromTicks(1));
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-1", PermissionScope.Chain(projB))).IsNotNull();

      clock.Advance(TimeSpan.FromTicks(1));
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-1", PermissionScope.Chain(projB))).IsNull();
   }

   [Test]
   public async Task AspNetCoreCookieAuthCsrfProtectionAndSqliteStepUpElevationWorkEndToEnd()
   {
      var start = new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      await using var sqlite = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddSingleton(sqlite.Factory);
      builder.Services.AddBeskarTokens();
      builder.Services.AddBeskarPermissionSetEntityFrameworkCore<EfProjectPermissionMask, EfProjectPermissionCatalog, BeskarPermissionsDbContext>("Project");

      await using var app = builder.Build();

      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         SessionCookieName = "beskar_sess",
         EnforceCookieCsrfProtection = true,
         RequireOriginHeadersForCookieWrites = true,
         RejectInvalidCredentialsImmediately = true,
         PasetoValidation = new PasetoValidationOptions
         {
            AllowedVersions = [PasetoVersion.V4],
            AllowedPurposes = [PasetoPurpose.Local],
            ExpectedIssuer = "https://vault.test",
            ExpectedAudience = "vault-web"
         }
      });

      static PermissionScope[] ScopeOf(HttpContext ctx)
         => PermissionScope.Chain(
            PermissionScope.Organization("acme"),
            PermissionScope.Project(ctx.Request.RouteValues["projectId"]?.ToString() ?? "unknown"));

      app.MapGet("/projects/{projectId}", static () => Results.Text("readable"))
         .RequirePermissions(EfProjectPermissionMask.Read, targetTenantResolver: static _ => "acme", scopeResolver: ScopeOf);

      app.MapPost("/projects/{projectId}/deploy", static () => Results.Text("deployed"))
         .RequirePermissions(
            EfProjectPermissionMask.Delete,
            requireMfa: true,
            maxMfaAge: TimeSpan.FromMinutes(30),
            targetTenantResolver: static _ => "acme",
            scopeResolver: ScopeOf);

      await app.StartAsync();

      try
      {
         var baseUrl = app.Urls.First();
         var origin = new Uri(baseUrl).GetLeftPart(UriPartial.Authority);

         var memberships = app.Services.GetRequiredService<IPermissionMembershipStore>();
         var elevations = app.Services.GetRequiredService<IMfaElevationStore>();
         var paseto = app.Services.GetRequiredService<IPasetoTokenService>();
         var apiKeys = app.Services.GetRequiredService<IApiKeyService>();

         await memberships.AssignRoleToSubjectAsync("user:alice", "Owner", "acme", PermissionScope.Organization("acme"));

         var cookieToken1 = paseto.Issue(new PasetoIssueRequest
         {
            Version = PasetoVersion.V4,
            Purpose = PasetoPurpose.Local,
            Subject = "user:alice",
            TenantId = "acme",
            TokenId = "sess-browser-1",
            Issuer = "https://vault.test",
            Audience = "vault-web",
            Lifetime = TimeSpan.FromHours(4),
            AuthMethods = ["pwd"]
         }).Success!;

         var cookieToken2 = paseto.Issue(new PasetoIssueRequest
         {
            Version = PasetoVersion.V4,
            Purpose = PasetoPurpose.Local,
            Subject = "user:alice",
            TenantId = "acme",
            TokenId = "sess-browser-2",
            Issuer = "https://vault.test",
            Audience = "vault-web",
            Lifetime = TimeSpan.FromHours(4),
            AuthMethods = ["pwd"]
         }).Success!;

         var apiKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "user:alice",
            TenantId = "acme",
            Scopes = ["proj:read"]
         })).Success.PlaintextKey;

         using var handler = new HttpClientHandler { UseCookies = false };
         using var client = new HttpClient(handler) { BaseAddress = new Uri(baseUrl) };

         using (var getReq = new HttpRequestMessage(HttpMethod.Get, "/projects/apollo"))
         {
            getReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            var resp = await client.SendAsync(getReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         using (var apiKeyInCookieReq = new HttpRequestMessage(HttpMethod.Get, "/projects/apollo"))
         {
            apiKeyInCookieReq.Headers.Add("Cookie", $"beskar_sess={apiKey}");
            var resp = await client.SendAsync(apiKeyInCookieReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
         }

         using (var missingOriginReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            missingOriginReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            var resp = await client.SendAsync(missingOriginReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await resp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("CsrfRejected", StringComparison.Ordinal)).IsTrue();
         }

         using (var crossSiteReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            crossSiteReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            crossSiteReq.Headers.Add("Sec-Fetch-Site", "cross-site");
            crossSiteReq.Headers.Add("Origin", origin);
            var resp = await client.SendAsync(crossSiteReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var fetchSiteNoneReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            fetchSiteNoneReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            fetchSiteNoneReq.Headers.Add("Sec-Fetch-Site", "none");
            fetchSiteNoneReq.Headers.Add("Origin", origin);
            var resp = await client.SendAsync(fetchSiteNoneReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var evilOriginReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            evilOriginReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            evilOriginReq.Headers.Add("Sec-Fetch-Site", "same-origin");
            evilOriginReq.Headers.Add("Origin", "https://evil.example");
            var resp = await client.SendAsync(evilOriginReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var preElevReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            preElevReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            preElevReq.Headers.Add("Sec-Fetch-Site", "same-origin");
            preElevReq.Headers.Add("Origin", origin);
            var resp = await client.SendAsync(preElevReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await resp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("MfaRequired", StringComparison.Ordinal)).IsTrue();
         }

         await elevations.GrantElevationAsync(
            "user:alice",
            TimeSpan.FromMinutes(30),
            tenantId: "acme",
            sessionId: "sess-browser-1",
            scope: PermissionScope.Organization("acme"),
            method: "totp");

         using (var elevatedReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            elevatedReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            elevatedReq.Headers.Add("Sec-Fetch-Site", "same-origin");
            elevatedReq.Headers.Add("Origin", origin);
            var resp = await client.SendAsync(elevatedReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         using (var otherSessionReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            otherSessionReq.Headers.Add("Cookie", $"beskar_sess={cookieToken2}");
            otherSessionReq.Headers.Add("Sec-Fetch-Site", "same-origin");
            otherSessionReq.Headers.Add("Origin", origin);
            var resp = await client.SendAsync(otherSessionReq);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await resp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("MfaRequired", StringComparison.Ordinal)).IsTrue();
         }

         var pipePrincipal = new PipelinePrincipal(
            "user:alice",
            "Alice",
            "acme",
            [],
            [],
            start.AddHours(4),
            tokenId: "sess-browser-1");
         var pipeEvaluator = app.Services.GetRequiredService<IScopedPermissionEvaluator<EfProjectPermissionMask>>();
         var pipeDecision = await pipeEvaluator.EvaluateAsync(
            pipePrincipal,
            EfProjectPermissionMask.Delete,
            scopeHierarchy: PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("apollo")),
            targetTenantId: "acme",
            requireMfa: true,
            maxMfaAge: TimeSpan.FromMinutes(30));
         await Assert.That(pipeDecision.IsAllowed).IsTrue();

         clock.Advance(TimeSpan.FromMinutes(31));

         using (var expiredElevReq = new HttpRequestMessage(HttpMethod.Post, "/projects/apollo/deploy"))
         {
            expiredElevReq.Headers.Add("Cookie", $"beskar_sess={cookieToken1}");
            expiredElevReq.Headers.Add("Sec-Fetch-Site", "same-origin");
            expiredElevReq.Headers.Add("Origin", origin);
            var resp = await client.SendAsync(expiredElevReq);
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
   public async Task PruneExpiredAsyncDeletesOnlyExpiredRowsAndReturnsCount()
   {
      var start = new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      await using var sqlite = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(sqlite.Factory, clock);

      await store.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(10), tenantId: "acme", sessionId: "s1");
      await store.GrantElevationAsync("user:bob", TimeSpan.FromMinutes(15), tenantId: "acme", sessionId: "s2");
      await store.GrantElevationAsync("user:carol", TimeSpan.FromMinutes(60), tenantId: "acme", sessionId: "s3");

      await Assert.That(await store.PruneExpiredAsync()).IsEqualTo(0);

      clock.Advance(TimeSpan.FromMinutes(15));

      var pruned = await store.PruneExpiredAsync();
      await Assert.That(pruned).IsEqualTo(2);
      await Assert.That(await store.PruneExpiredAsync()).IsEqualTo(0);

      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "s1")).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("user:bob", "acme", "s2")).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("user:carol", "acme", "s3")).IsNotNull();
   }
}
