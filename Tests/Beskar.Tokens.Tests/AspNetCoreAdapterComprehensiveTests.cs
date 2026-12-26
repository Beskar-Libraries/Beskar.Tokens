using System.Net;
using System.Text;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.DependencyInjection;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Paseto;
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

public sealed class AspNetCoreAdapterComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments("Bearer abc.def.ghi", true, "abc.def.ghi")]
   [Arguments("bearer abc.def.ghi", true, "abc.def.ghi")]
   [Arguments("BEARER    v4.local.payload", true, "v4.local.payload")]
   [Arguments("  Bearer   tok123  ", true, "tok123")]
   [Arguments("", false, "")]
   [Arguments("   ", false, "")]
   [Arguments("Bearer", false, "")]
   [Arguments("Bearer ", false, "")]
   [Arguments("Bearer    ", false, "")]
   [Arguments("Basic dXNlcjpwYXNz", false, "")]
   [Arguments("Bearer tok with space", false, "")]
   [Arguments("Bearer tok\r\nEvil: 1", false, "")]
   [Arguments("Bearer tok\nval", false, "")]
   [Arguments("Bearer tok\tval", false, "")]
   [Arguments("Bearer tok\0val", false, "")]
   [Arguments("Bearer tok\x7Fval", false, "")]
   public async Task TokenHeaderExtractorBearerMatrixValidatesStrictly(string header, bool expectedOk, string expectedToken)
   {
      var ok = TokenHeaderExtractor.TryExtractBearer(header.AsSpan(), out var token);
      var extracted = ok ? token.ToString() : string.Empty;

      await Assert.That(ok).IsEqualTo(expectedOk);
      await Assert.That(extracted).IsEqualTo(expectedToken);
   }

   [Test]
   [Arguments("bsk_live_abc123456_secret", true, "bsk_live_abc123456_secret")]
   [Arguments("   bsk_live_abc123456_secret   ", true, "bsk_live_abc123456_secret")]
   [Arguments("", false, "")]
   [Arguments("   ", false, "")]
   [Arguments("key with space", false, "")]
   [Arguments("key\r\ninject", false, "")]
   [Arguments("key\tinject", false, "")]
   [Arguments("key\0null", false, "")]
   [Arguments("key\u0080high", false, "")]
   public async Task TokenHeaderExtractorApiKeyMatrixValidatesStrictly(string header, bool expectedOk, string expectedKey)
   {
      var ok = TokenHeaderExtractor.TryExtractApiKey(header.AsSpan(), out var key);
      var extracted = ok ? key.ToString() : string.Empty;

      await Assert.That(ok).IsEqualTo(expectedOk);
      await Assert.That(extracted).IsEqualTo(expectedKey);
   }

   [Test]
   [Arguments("GET", null, null, null, true, 200)]
   [Arguments("HEAD", null, null, null, true, 200)]
   [Arguments("OPTIONS", null, null, null, true, 200)]
   [Arguments("POST", null, null, null, true, 403)]
   [Arguments("PUT", null, null, null, true, 403)]
   [Arguments("PATCH", null, null, null, true, 403)]
   [Arguments("DELETE", null, null, null, true, 403)]
   [Arguments("POST", "same-origin", "https://app.test", null, true, 200)]
   [Arguments("POST", "cross-site", "https://app.test", null, true, 403)]
   [Arguments("POST", "same-site", "https://app.test", null, true, 403)]
   [Arguments("POST", "none", "https://app.test", null, true, 403)]
   [Arguments("POST", "same-origin", "https://evil.test", null, true, 403)]
   [Arguments("POST", "same-origin", "http://app.test", null, true, 403)]
   [Arguments("POST", "same-origin", "https://app.test:8443", null, true, 403)]
   [Arguments("POST", null, "https://app.test", null, true, 200)]
   [Arguments("POST", null, "https://evil.test", null, true, 403)]
   [Arguments("POST", null, "null", null, true, 403)]
   [Arguments("POST", null, null, "https://app.test/settings", true, 200)]
   [Arguments("POST", null, null, "https://evil.test/attack", true, 403)]
   [Arguments("POST", null, null, "not-a-uri", true, 403)]
   [Arguments("POST", null, null, null, false, 200)]
   [Arguments("POST", null, null, "https://evil.test/attack", false, 403)]
   public async Task MiddlewareCookieCsrfMatrixEnforcesMethodFetchSiteOriginAndReferer(
      string method,
      string? fetchSite,
      string? origin,
      string? referer,
      bool requireOriginHeaders,
      int expectedStatusCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "mw", clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);

      var cookieToken = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user:csrf",
         Lifetime = TimeSpan.FromMinutes(30)
      }).Success!;

      var reachedNext = false;
      var middleware = new BeskarTokenAuthenticationMiddleware(
         next: ctx =>
         {
            reachedNext = true;
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
         },
         jwtService: null,
         pasetoService: paseto,
         apiKeyService: null,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "beskar_sid",
            EnforceCookieCsrfProtection = true,
            RequireOriginHeadersForCookieWrites = requireOriginHeaders
         });

      var context = new DefaultHttpContext();
      context.Request.Method = method;
      context.Request.Scheme = "https";
      context.Request.Host = new HostString("app.test");
      context.Request.Headers.Cookie = $"beskar_sid={cookieToken}";

      if (fetchSite is not null)
      {
         context.Request.Headers["Sec-Fetch-Site"] = fetchSite;
      }

      if (origin is not null)
      {
         context.Request.Headers.Origin = origin;
      }

      if (referer is not null)
      {
         context.Request.Headers.Referer = referer;
      }

      await middleware.InvokeAsync(context);

      await Assert.That(context.Response.StatusCode).IsEqualTo(expectedStatusCode);
      await Assert.That(reachedNext).IsEqualTo(expectedStatusCode == 200);
   }

   [Test]
   [Arguments("https://app.test", "same-origin", 200)]
   [Arguments("https://evil.test", "cross-site", 403)]
   [Arguments(null, null, 403)]
   public async Task MiddlewareEnforcesSameOriginOnWebSocketUpgradeGetWithSessionCookie(
      string? origin,
      string? fetchSite,
      int expectedStatus)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "ws", clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);
      var token = paseto.Issue(new PasetoIssueRequest { Subject = "user:ws", Lifetime = TimeSpan.FromMinutes(10) }).Success!;

      var middleware = new BeskarTokenAuthenticationMiddleware(
         next: static ctx =>
         {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
         },
         jwtService: null,
         pasetoService: paseto,
         apiKeyService: null,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "beskar_sid",
            EnforceCookieCsrfProtection = true,
            RequireOriginHeadersForCookieWrites = true
         });

      var context = new DefaultHttpContext();
      context.Request.Method = HttpMethods.Get;
      context.Request.Scheme = "https";
      context.Request.Host = new HostString("app.test");
      context.Request.Headers.Cookie = $"beskar_sid={token}";
      context.Request.Headers.Upgrade = "websocket";

      if (origin is not null)
      {
         context.Request.Headers.Origin = origin;
      }

      if (fetchSite is not null)
      {
         context.Request.Headers["Sec-Fetch-Site"] = fetchSite;
      }

      await middleware.InvokeAsync(context);
      await Assert.That(context.Response.StatusCode).IsEqualTo(expectedStatus);
   }

   [Test]
   [Arguments(true, 401)]
   [Arguments(false, 200)]
   public async Task MiddlewareRejectInvalidCredentialsImmediatelyControlsShortCircuit(bool rejectImmediately, int expectedStatus)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "mw", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);

      var middleware = new BeskarTokenAuthenticationMiddleware(
         next: static ctx =>
         {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
         },
         jwtService: jwt,
         pasetoService: null,
         apiKeyService: null,
         options: new BeskarTokenAuthOptions { RejectInvalidCredentialsImmediately = rejectImmediately });

      var ctx = new DefaultHttpContext();
      ctx.Request.Method = HttpMethods.Get;
      ctx.Request.Headers.Authorization = "Bearer invalid.jwt.token";

      await middleware.InvokeAsync(ctx);

      await Assert.That(ctx.Response.StatusCode).IsEqualTo(expectedStatus);
      await Assert.That(ctx.GetBeskarAuthContext().IsAuthenticated).IsFalse();
   }

   [Test]
   [Arguments(true, true)]
   [Arguments(false, false)]
   public async Task MiddlewareRespectsAllowIssuedAtFallbackForMfaTimeSetting(bool allowFallback, bool expectMfaTimestamp)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "mfa", clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);

      var token = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "user:mfa",
         AuthMethods = ["mfa"],
         AuthTimeUtc = null,
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      BeskarAuthContext? captured = null;
      var middleware = new BeskarTokenAuthenticationMiddleware(
         next: ctx =>
         {
            captured = ctx.GetBeskarAuthContext();
            return Task.CompletedTask;
         },
         jwtService: jwt,
         pasetoService: null,
         apiKeyService: null,
         options: new BeskarTokenAuthOptions
         {
            AllowIssuedAtFallbackForMfaTime = allowFallback,
            JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256], ClockSkew = TimeSpan.Zero }
         });

      var ctx = new DefaultHttpContext();
      ctx.Request.Method = HttpMethods.Get;
      ctx.Request.Headers.Authorization = $"Bearer {token}";

      await middleware.InvokeAsync(ctx);

      await Assert.That(captured).IsNotNull();
      await Assert.That(captured!.IsAuthenticated).IsTrue();
      await Assert.That(captured.MfaVerifiedAtUtc.HasValue).IsEqualTo(expectMfaTimestamp);
   }

   [Test]
   public async Task AspNetCoreMapJwksAndRequirePermissionsModesWorkEndToEnd()
   {
      var clock = new DeterministicTestClock(BaseTime);
      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddBeskarTokens();
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      var asym = (InMemoryAsymmetricTokenKeyProvider)app.Services.GetRequiredService<IAsymmetricTokenKeyProvider>();
      asym.GenerateKey("jwks-ed", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.EdDSA], ClockSkew = TimeSpan.Zero }
      });

      app.MapBeskarJwks();

      app.MapGet("/any", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.OrdersRead | TestApiPermissionMask.AdminRoot, mode: PermissionCheckMode.Any);

      app.MapGet("/none", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.OrdersWrite, mode: PermissionCheckMode.None);

      app.MapGet("/scope-optin", static () => Results.Text("ok"))
         .RequirePermissions(TestApiPermissionMask.OrdersRead, treatTokenScopesAsGrants: true);

      await app.StartAsync();

      try
      {
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();
         var readerToken = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "user:1",
            Roles = ["Reader"],
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         var writerToken = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "user:writer",
            Roles = ["Writer"],
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         var scopeOnlyToken = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "svc:reader",
            Scopes = ["orders:read"],
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

         var jwksResp = await client.GetAsync("/.well-known/jwks.json");
         var jwksBody = await jwksResp.Content.ReadAsStringAsync();
         await Assert.That(jwksResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(jwksBody.Contains("jwks-ed", StringComparison.Ordinal)).IsTrue();

         var anyAllowed = await SendBearerGetAsync(client, "/any", readerToken);
         var noneAllowed = await SendBearerGetAsync(client, "/none", readerToken);
         var noneDenied = await SendBearerGetAsync(client, "/none", writerToken);
         var scopeOptInAllowed = await SendBearerGetAsync(client, "/scope-optin", scopeOnlyToken);
         var unauthDenied = await client.GetAsync("/any");

         await Assert.That(anyAllowed).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(noneAllowed).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(noneDenied).IsEqualTo(HttpStatusCode.Forbidden);
         await Assert.That(scopeOptInAllowed).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(unauthDenied.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
      }
      finally
      {
         await app.StopAsync();
      }
   }

   private static async Task<HttpStatusCode> SendBearerGetAsync(HttpClient client, string path, string token)
   {
      using var req = new HttpRequestMessage(HttpMethod.Get, path);
      req.Headers.Add("Authorization", $"Bearer {token}");
      using var resp = await client.SendAsync(req);
      return resp.StatusCode;
   }
}
