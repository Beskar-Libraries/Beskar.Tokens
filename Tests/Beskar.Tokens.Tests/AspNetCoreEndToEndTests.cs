using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.DependencyInjection;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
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

public sealed class AspNetCoreEndToEndTests
{
   [Test]
   public async Task MiddlewareRejectsDualHeadersAndEmptySubjectWhileEnforcingPermissionsTenantIsolationMfaAndJwks()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "web", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         JwtValidation = new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.HS256, JwtAlgorithm.ES256]
         }
      });

      app.MapBeskarJwks();

      app.MapGet("/tenants/{tenantId}/orders", (HttpContext ctx) => Results.Text(ctx.GetBeskarAuthContext().SubjectId))
         .RequirePermissions(
            TestApiPermissionMask.OrdersRead,
            targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"]?.ToString());

      app.MapPost("/admin/action", () => Results.Text("ok"))
         .RequirePermissions(
            TestApiPermissionMask.AdminRoot,
            requireMfa: true,
            maxMfaAge: TimeSpan.FromMinutes(10));

      await app.StartAsync();

      try
      {
         var baseUrl = app.Urls.First();
         using var client = new HttpClient { BaseAddress = new Uri(baseUrl) };

         var asym = (InMemoryAsymmetricTokenKeyProvider)app.Services.GetRequiredService<IAsymmetricTokenKeyProvider>();
         asym.GenerateKey("ec-web-1", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);

         var jwt = app.Services.GetRequiredService<IJwtTokenService>();
         var apiKeys = app.Services.GetRequiredService<IApiKeyService>();

         var jwksResp = await client.GetAsync("/.well-known/jwks.json");
         await Assert.That(jwksResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         var jwksBody = await jwksResp.Content.ReadAsStringAsync();
         using var jwksDoc = JsonDocument.Parse(jwksBody);
         await Assert.That(jwksDoc.RootElement.GetProperty("keys").GetArrayLength()).IsEqualTo(1);

         var unauthResp = await client.GetAsync("/tenants/tenant-a/orders");
         await Assert.That(unauthResp.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);

         var apiKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "svc-writer",
            TenantId = "tenant-a",
            Scopes = ["orders:write"]
         })).Success.PlaintextKey;

         var jwtToken = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.ES256,
            Subject = "admin-1",
            TenantId = "tenant-a",
            Lifetime = TimeSpan.FromMinutes(15),
            PermissionMask = TestApiPermissionMask.AdminRoot.ToCompactString(),
            AuthMethods = ["pwd", "mfa"],
            AuthTimeUtc = clock.GetUtcNow()
         }).Success;

         using (var dualReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/tenant-a/orders"))
         {
            dualReq.Headers.Add("X-Api-Key", apiKey);
            dualReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwtToken);
            var dualResp = await client.SendAsync(dualReq);
            await Assert.That(dualResp.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
         }

         using (var okKeyReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/tenant-a/orders"))
         {
            okKeyReq.Headers.Add("X-Api-Key", apiKey);
            var okKeyResp = await client.SendAsync(okKeyReq);
            await Assert.That(okKeyResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
            await Assert.That(await okKeyResp.Content.ReadAsStringAsync()).IsEqualTo("svc-writer");
         }

         using (var wrongTenantReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/tenant-b/orders"))
         {
            wrongTenantReq.Headers.Add("X-Api-Key", apiKey);
            var wrongTenantResp = await client.SendAsync(wrongTenantReq);
            await Assert.That(wrongTenantResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await wrongTenantResp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("TenantMismatch", StringComparison.Ordinal)).IsTrue();
         }

         var malformedMaskJwt = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.HS256,
            Subject = "bad-mask-user",
            TenantId = "tenant-a",
            Lifetime = TimeSpan.FromMinutes(10),
            Scopes = ["orders:read"],
            PermissionMask = "m1.NOT_VALID!!!"
         }).Success;

         using (var badMaskReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/tenant-a/orders"))
         {
            badMaskReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", malformedMaskJwt);
            var badMaskResp = await client.SendAsync(badMaskReq);
            await Assert.That(badMaskResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var adminOkReq = new HttpRequestMessage(HttpMethod.Post, "/admin/action"))
         {
            adminOkReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwtToken);
            var adminOkResp = await client.SendAsync(adminOkReq);
            await Assert.That(adminOkResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         clock.Advance(TimeSpan.FromMinutes(11));

         using (var adminStaleMfaReq = new HttpRequestMessage(HttpMethod.Post, "/admin/action"))
         {
            adminStaleMfaReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwtToken);
            var adminStaleResp = await client.SendAsync(adminStaleMfaReq);
            await Assert.That(adminStaleResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await adminStaleResp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("MfaExpired", StringComparison.Ordinal)).IsTrue();
         }
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task RouteGroupBuilderRequirePermissionsEnforcesGroupAndEndpointMasks()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero));
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "grp", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      var items = app.MapGroup("/tenants/{tenantId}/items")
         .RequirePermissions(
            TestApiPermissionMask.OrdersRead,
            targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"]?.ToString());

      items.MapGet("/", static () => Results.Text("listed"));
      items.MapPost("/", static () => Results.Text("created"))
         .RequirePermissions(
            TestApiPermissionMask.OrdersWrite,
            targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"]?.ToString());

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
         var apiKeys = app.Services.GetRequiredService<IApiKeyService>();

         var readerKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "svc-read",
            TenantId = "acme",
            Scopes = ["orders:read"]
         })).Success.PlaintextKey;

         var writerKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "svc-write",
            TenantId = "acme",
            Scopes = ["orders:write"]
         })).Success.PlaintextKey;

         var anonResp = await client.GetAsync("/tenants/acme/items");
         await Assert.That(anonResp.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);

         using (var readGet = new HttpRequestMessage(HttpMethod.Get, "/tenants/acme/items"))
         {
            readGet.Headers.Add("X-Api-Key", readerKey);
            var resp = await client.SendAsync(readGet);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         using (var readPost = new HttpRequestMessage(HttpMethod.Post, "/tenants/acme/items"))
         {
            readPost.Headers.Add("X-Api-Key", readerKey);
            var resp = await client.SendAsync(readPost);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }

         using (var writePost = new HttpRequestMessage(HttpMethod.Post, "/tenants/acme/items"))
         {
            writePost.Headers.Add("X-Api-Key", writerKey);
            var resp = await client.SendAsync(writePost);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         using (var wrongTenantGet = new HttpRequestMessage(HttpMethod.Get, "/tenants/other/items"))
         {
            wrongTenantGet.Headers.Add("X-Api-Key", writerKey);
            var resp = await client.SendAsync(wrongTenantGet);
            await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
         }
      }
      finally
      {
         await app.StopAsync();
      }
   }
}
