using System.Globalization;
using System.Net.Http.Headers;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.DependencyInjection;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Stores;

namespace Beskar.Tokens.AspNetCore.Example;

/// <summary>
/// Standalone self-hosted Minimal API example demonstrating <c>Beskar.Tokens.AspNetCore</c>:
/// <c>UseBeskarTokens</c> middleware (Bearer JWT/PASETO + <c>X-Api-Key</c>), RFC 7517 <c>MapBeskarJwks</c>,
/// <c>RouteGroupBuilder.RequirePermissions</c>, O(1) bitmask endpoint filters with tenant isolation,
/// scope attenuation, explicit denies, JWT <c>amr</c> MFA, and server-side <see cref="IMfaElevationStore"/> step-up elevation.
/// </summary>
public static class Program
{
   /// <summary>Runs the <c>Beskar.Tokens.AspNetCore</c> Minimal API example.</summary>
   public static async Task Main()
   {
      Console.WriteLine("=== Beskar.Tokens.AspNetCore Adapter Example ===");
      Console.WriteLine();

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddBeskarTokens();
      builder.Services.AddBeskarPermissionSet<WebApiPermissionMask, WebApiPermissionCatalog>();

      await using var app = builder.Build();

      var asymKeys = (InMemoryAsymmetricTokenKeyProvider)app.Services.GetRequiredService<IAsymmetricTokenKeyProvider>();
      asymKeys.GenerateKey("web-ed25519-v1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         RejectInvalidCredentialsImmediately = true,
         JwtValidation = new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.EdDSA],
            ExpectedIssuer = "https://auth.example.com",
            ExpectedAudience = "orders-web-api"
         }
      });

      app.MapBeskarJwks();

      var orders = app.MapGroup("/tenants/{tenantId}/orders")
         .RequirePermissions(
            WebApiPermissionMask.OrdersRead,
            targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string);

      orders.MapGet("/", static (HttpContext ctx, string tenantId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"tenant\":\"{tenantId}\",\"subject\":\"{auth.SubjectId}\",\"format\":\"{auth.Format.ToFastString()}\"}}",
            "application/json; charset=utf-8");
      });

      orders.MapPost("/", static (HttpContext ctx, string tenantId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"created\":true,\"tenant\":\"{tenantId}\",\"subject\":\"{auth.SubjectId}\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         WebApiPermissionMask.OrdersWrite,
         targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string);

      orders.MapDelete("/{id}", static (HttpContext ctx, string tenantId, string id) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"deleted\":\"{id}\",\"tenant\":\"{tenantId}\",\"subject\":\"{auth.SubjectId}\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         WebApiPermissionMask.OrdersDelete,
         requireMfa: true,
         maxMfaAge: TimeSpan.FromMinutes(15),
         targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string);

      await app.StartAsync();

      try
      {
         var jwtService = app.Services.GetRequiredService<IJwtTokenService>();
         var apiKeyService = app.Services.GetRequiredService<IApiKeyService>();
         var mfaElevationStore = app.Services.GetRequiredService<IMfaElevationStore>();
         var now = DateTimeOffset.UtcNow;

         var managerJwtNoMfa = jwtService.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "mgr-1",
            Issuer = "https://auth.example.com",
            Audiences = ["orders-web-api"],
            TenantId = "acme",
            Roles = ["Manager"],
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success;

         var managerJwtWithMfa = jwtService.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "mgr-2",
            Issuer = "https://auth.example.com",
            Audiences = ["orders-web-api"],
            TenantId = "acme",
            Roles = ["Manager"],
            AuthMethods = ["pwd", "mfa"],
            AuthTimeUtc = now,
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success;

         var deniedRoleJwt = jwtService.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "mgr-restricted",
            Issuer = "https://auth.example.com",
            Audiences = ["orders-web-api"],
            TenantId = "acme",
            Roles = ["Manager", "AuditedManager"],
            AuthMethods = ["pwd", "mfa"],
            AuthTimeUtc = now,
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success;

         var readOnlyApiKey = (await apiKeyService.CreateAsync(new ApiKeyCreateRequest
         {
            OwnerId = "svc-reader",
            TenantId = "acme",
            Name = "Reporting Reader",
            Scopes = ["orders:read"]
         })).Success;

         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

         using var jwksResp = await client.GetAsync("/.well-known/jwks.json");
         var jwksBody = await jwksResp.Content.ReadAsStringAsync();
         Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"1. GET /.well-known/jwks.json -> {(int)jwksResp.StatusCode} ({jwksBody.Length} chars, nosniff={jwksResp.Headers.Contains("X-Content-Type-Options")})."));

         using var anonResp = await client.GetAsync("/tenants/acme/orders");
         Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"2. Anonymous GET /tenants/acme/orders -> {(int)anonResp.StatusCode} (WWW-Authenticate='{anonResp.Headers.WwwAuthenticate}')."));

         using var okJwtReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/acme/orders");
         okJwtReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managerJwtNoMfa);
         using var okJwtResp = await client.SendAsync(okJwtReq);

         using var crossTenantReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/other-co/orders");
         crossTenantReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managerJwtNoMfa);
         using var crossTenantResp = await client.SendAsync(crossTenantReq);
         var crossTenantBody = await crossTenantResp.Content.ReadAsStringAsync();

         Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"3. EdDSA JWT (RouteGroupBuilder) -> matching tenant={(int)okJwtResp.StatusCode}, cross-tenant={(int)crossTenantResp.StatusCode} ({crossTenantBody})."));

         using var keyReadReq = new HttpRequestMessage(HttpMethod.Get, "/tenants/acme/orders");
         keyReadReq.Headers.Add("X-Api-Key", readOnlyApiKey.PlaintextKey);
         using var keyReadResp = await client.SendAsync(keyReadReq);

         using var keyWriteReq = new HttpRequestMessage(HttpMethod.Post, "/tenants/acme/orders");
         keyWriteReq.Headers.Add("X-Api-Key", readOnlyApiKey.PlaintextKey);
         using var keyWriteResp = await client.SendAsync(keyWriteReq);
         var keyWriteBody = await keyWriteResp.Content.ReadAsStringAsync();

         Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"4. X-Api-Key (orders:read) -> GET={(int)keyReadResp.StatusCode}, POST={(int)keyWriteResp.StatusCode} ({keyWriteBody})."));

         using var delNoMfaReq = new HttpRequestMessage(HttpMethod.Delete, "/tenants/acme/orders/42");
         delNoMfaReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managerJwtNoMfa);
         using var delNoMfaResp = await client.SendAsync(delNoMfaReq);

         await mfaElevationStore.GrantElevationAsync("mgr-1", TimeSpan.FromMinutes(30), tenantId: "acme", method: "totp");

         using var delElevatedReq = new HttpRequestMessage(HttpMethod.Delete, "/tenants/acme/orders/42");
         delElevatedReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managerJwtNoMfa);
         using var delElevatedResp = await client.SendAsync(delElevatedReq);

         using var delWithMfaReq = new HttpRequestMessage(HttpMethod.Delete, "/tenants/acme/orders/42");
         delWithMfaReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", managerJwtWithMfa);
         using var delWithMfaResp = await client.SendAsync(delWithMfaReq);

         using var delDeniedRoleReq = new HttpRequestMessage(HttpMethod.Delete, "/tenants/acme/orders/42");
         delDeniedRoleReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", deniedRoleJwt);
         using var delDeniedRoleResp = await client.SendAsync(delDeniedRoleReq);
         var delDeniedBody = await delDeniedRoleResp.Content.ReadAsStringAsync();

         Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"5. Step-up MFA & Explicit Deny DELETE -> noMfa={(int)delNoMfaResp.StatusCode}, serverElevatedSameJwt={(int)delElevatedResp.StatusCode}, jwtMfaClaim={(int)delWithMfaResp.StatusCode}, deniedRole={(int)delDeniedRoleResp.StatusCode} ({delDeniedBody})."));
      }
      finally
      {
         await app.StopAsync();
      }

      Console.WriteLine();
      Console.WriteLine("Beskar.Tokens.AspNetCore example completed cleanly.");
   }
}
