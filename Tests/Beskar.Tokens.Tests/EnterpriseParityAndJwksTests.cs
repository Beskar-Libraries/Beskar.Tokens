using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Permissions.DependencyInjection;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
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

public sealed class EnterpriseParityAndJwksTests
{
   [Test]
   public async Task JwtEdDsaAndAllAsymmetricFamiliesRoundTripThroughJwksExportAndImport()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var issuerKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      issuerKeys.GenerateKey("ec-256", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      issuerKeys.GenerateKey("ec-384", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);
      issuerKeys.GenerateKey("ec-521", AsymmetricKeyAlgorithm.EcdsaP521, makeActive: true);
      issuerKeys.GenerateKey("rsa-2048", AsymmetricKeyAlgorithm.Rsa2048, makeActive: true);
      issuerKeys.GenerateKey("ed-25519", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      var issuerJwt = new JwtTokenService(asymmetricKeyProvider: issuerKeys, timeProvider: clock);
      var jwksJson = issuerJwt.ExportJwksJson();

      using var verifierKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      verifierKeys.GenerateKey("local-signer", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      var importRes = verifierKeys.ImportJwksJson(jwksJson.AsSpan());
      await Assert.That(importRes.Failed).IsFalse();
      await Assert.That(importRes.Success).IsEqualTo(5);

      var verifierJwt = new JwtTokenService(asymmetricKeyProvider: verifierKeys, timeProvider: clock);
      var allAlgs = new[]
      {
         JwtAlgorithm.ES256,
         JwtAlgorithm.ES384,
         JwtAlgorithm.ES512,
         JwtAlgorithm.RS256,
         JwtAlgorithm.PS256,
         JwtAlgorithm.EdDSA
      };

      for (var i = 0; i < allAlgs.Length; i++)
      {
         var alg = allAlgs[i];
         var issued = issuerJwt.Issue(new JwtIssueRequest
         {
            Algorithm = alg,
            Subject = "jwks-user",
            Issuer = "https://idp.beskar.dev",
            Audiences = ["api"],
            Lifetime = TimeSpan.FromMinutes(15)
         });

         await Assert.That(issued.Failed).IsFalse();

         var validated = verifierJwt.Validate(
            issued.Success!.AsSpan(),
            new JwtValidationOptions
            {
               AllowedAlgorithms = [alg],
               ExpectedIssuer = "https://idp.beskar.dev",
               ExpectedAudience = "api"
            });

         await Assert.That(validated.Failed).IsFalse();
         await Assert.That(validated.Success!.Subject).IsEqualTo("jwks-user");
         await Assert.That(validated.Success.Header.Algorithm).IsEqualTo(alg);
      }

      var signWithImported = verifierJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         KeyId = "ed-25519",
         Subject = "u1"
      });
      await Assert.That(signWithImported.Failed).IsTrue();
      await Assert.That(signWithImported.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      var signWithLocalStillWorks = verifierJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         Subject = "u1"
      });
      await Assert.That(signWithLocalStillWorks.Failed).IsFalse();
      await Assert.That(verifierJwt.PeekHeader(signWithLocalStillWorks.Success!.AsSpan()).Success.KeyId).IsEqualTo("local-signer");

      var encOnlyJwks = "{\"keys\":[{\"kty\":\"OKP\",\"use\":\"enc\",\"kid\":\"enc-1\",\"crv\":\"Ed25519\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}";
      var encRes = verifierKeys.ImportJwksJson(encOnlyJwks.AsSpan());
      await Assert.That(encRes.Failed).IsFalse();
      await Assert.That(encRes.Success).IsEqualTo(0);

      var smallOrderJwks = "{\"keys\":[{\"kty\":\"OKP\",\"use\":\"sig\",\"kid\":\"bad-ed\",\"crv\":\"Ed25519\",\"x\":\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}";
      await Assert.That(verifierKeys.ImportJwksJson(smallOrderJwks.AsSpan()).Failed).IsTrue();

      using var weakRsa = RSA.Create(1024);
      var weakParams = weakRsa.ExportParameters(includePrivateParameters: false);
      var weakJwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"weak-rsa\",\"n\":\"{Base64Url.EncodeToString(weakParams.Modulus!)}\",\"e\":\"{Base64Url.EncodeToString(weakParams.Exponent!)}\"}}]}}";
      await Assert.That(verifierKeys.ImportJwksJson(weakJwks.AsSpan()).Failed).IsTrue();

      var dupKeyJwks = "{\"keys\":[],\"keys\":[]}";
      await Assert.That(verifierKeys.ImportJwksJson(dupKeyJwks.AsSpan()).Failed).IsTrue();
   }

   [Test]
   public async Task PasetoSupportsMfaStepUpSessionInvalidationAndRejectsScopeSmuggling()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pas", clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddBeskarTokens(symTemplate);
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();
      app.UseBeskarTokens();

      app.MapPost("/secure/paseto-mfa", () => Results.Text("paseto-mfa-ok"))
         .RequirePermissions(
            TestApiPermissionMask.AdminRoot,
            requireMfa: true,
            maxMfaAge: TimeSpan.FromMinutes(10));

      await app.StartAsync();

      try
      {
         var baseUrl = app.Urls.First();
         using var client = new HttpClient { BaseAddress = new Uri(baseUrl) };

         var paseto = app.Services.GetRequiredService<IPasetoTokenService>();
         var jwt = app.Services.GetRequiredService<IJwtTokenService>();

         var smuggledPaseto = paseto.Issue(new PasetoIssueRequest
         {
            Subject = "u1",
            Scopes = ["orders:read admin:root"]
         });
         await Assert.That(smuggledPaseto.Failed).IsTrue();
         await Assert.That(smuggledPaseto.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

         var smuggledJwt = jwt.Issue(new JwtIssueRequest
         {
            Subject = "u1",
            Scopes = ["orders:read admin:root"]
         });
         await Assert.That(smuggledJwt.Failed).IsTrue();
         await Assert.That(smuggledJwt.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

         var mfaToken = paseto.Issue(new PasetoIssueRequest
         {
            Version = PasetoVersion.V4,
            Purpose = PasetoPurpose.Local,
            Subject = "paseto-admin",
            TenantId = "t-1",
            Lifetime = TimeSpan.FromMinutes(30),
            PermissionMask = TestApiPermissionMask.AdminRoot.ToCompactString(),
            AuthTimeUtc = clock.GetUtcNow(),
            AuthMethods = ["pwd", "mfa"]
         }).Success!;

         var sessionInvalidated = paseto.Validate(
            mfaToken.AsSpan(),
            new PasetoValidationOptions { MinIssuedAtUtc = clock.GetUtcNow().AddMinutes(1), RequireTokenId = true });
         await Assert.That(sessionInvalidated.Failed).IsTrue();
         await Assert.That(sessionInvalidated.Error.Code).IsEqualTo(TokenErrorCode.InvalidIssuedAt);

         using (var okReq = new HttpRequestMessage(HttpMethod.Post, "/secure/paseto-mfa"))
         {
            okReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", mfaToken);
            var okResp = await client.SendAsync(okReq);
            await Assert.That(okResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         }

         clock.Advance(TimeSpan.FromMinutes(11));

         using (var staleReq = new HttpRequestMessage(HttpMethod.Post, "/secure/paseto-mfa"))
         {
            staleReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", mfaToken);
            var staleResp = await client.SendAsync(staleReq);
            await Assert.That(staleResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
            var body = await staleResp.Content.ReadAsStringAsync();
            await Assert.That(body.Contains("MfaExpired", StringComparison.Ordinal)).IsTrue();
         }
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task InvalidUtf8PayloadsFailClosedWithoutUnhandledExceptionsAcrossAllTokenEngines()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var key = new byte[32];
      RandomNumberGenerator.Fill(key);
      using var sym = new InMemorySymmetricTokenKeyProvider("k1", key, clock);

      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);

      byte[] invalidUtf8Payload =
      [
         (byte)'{', (byte)'"', (byte)'s', (byte)'u', (byte)'b', (byte)'"', (byte)':',
         (byte)'"', 0xFF, 0xFE, 0xC0, 0xAF, (byte)'"', (byte)'}'
      ];

      var hB64 = Base64Url.EncodeToString(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"kid\":\"k1\"}"));
      var pB64 = Base64Url.EncodeToString(invalidUtf8Payload);
      var signingInput = $"{hB64}.{pB64}";
      var mac = HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(signingInput));
      var badJwt = $"{signingInput}.{Base64Url.EncodeToString(mac)}";

      var jwtRes = jwt.Validate(badJwt.AsSpan());
      await Assert.That(jwtRes.Failed).IsTrue();
      await Assert.That(jwtRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var nonce = new byte[32];
      RandomNumberGenerator.Fill(nonce);
      var badPaseto = PasetoTokenService.EncryptV4LocalRaw(
         key,
         nonce,
         invalidUtf8Payload,
         Encoding.UTF8.GetBytes("{\"kid\":\"k1\"}"),
         default);

      var pasetoRes = paseto.Validate(badPaseto.AsSpan());
      await Assert.That(pasetoRes.Failed).IsTrue();
      await Assert.That(pasetoRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
   }

   [Test]
   public async Task ApiKeyAutoRehashUpgradesStoredPepperOnValidationAndSurvivesOldPepperRevocation()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InMemoryApiKeyStore();
      var service = new ApiKeyService(
         store,
         pepper,
         timeProvider: clock,
         options: new ApiKeyOptions { AutoRehashOnPepperRotation = true });

      var smuggledScope = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "u1",
         Scopes = ["orders:read admin:root"]
      });
      await Assert.That(smuggledScope.Failed).IsTrue();
      await Assert.That(smuggledScope.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var created = (await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "rehash-owner",
         Scopes = ["orders:read"]
      })).Success!;

      await Assert.That(created.Record.PepperKeyId).IsEqualTo("pep-v1");

      var newPepperId = pepper.RotateRandom(32, "pep");
      await Assert.That(newPepperId).IsEqualTo("pep-v2");

      var rehashedValidation = await service.ValidateAsync(created.PlaintextKey.AsMemory());
      await Assert.That(rehashedValidation.Failed).IsFalse();
      await Assert.That(rehashedValidation.Success!.Record.PepperKeyId).IsEqualTo("pep-v2");

      var persisted = await store.FindByPublicIdAsync(created.Record.PublicId);
      await Assert.That(persisted).IsNotNull();
      await Assert.That(persisted!.PepperKeyId).IsEqualTo("pep-v2");

      pepper.RevokeKey("pep-v1");

      var postRevokeValidation = await service.ValidateAsync(created.PlaintextKey.AsMemory());
      await Assert.That(postRevokeValidation.Failed).IsFalse();
   }

   [Test]
   public async Task HotpVerificationEnforcesLookAheadMonotonicCounterLockoutAndActionTokenBounds()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var replayStore = new InMemoryMfaReplayStore(clock);
      var totp = new TotpService(
         replayStore,
         timeProvider: clock,
         defaultOptions: new TotpOptions { MaxFailedAttempts = 3, LockoutDuration = TimeSpan.FromMinutes(10) });

      var rfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");
      var buf = new char[6];

      await Assert.That(totp.TryComputeHotp(rfcSecret, 0, buf, out _)).IsTrue();
      var code0 = new string(buf);
      await Assert.That(totp.TryComputeHotp(rfcSecret, 3, buf, out _)).IsTrue();
      var code3 = new string(buf);

      var v0 = totp.VerifyHotp(rfcSecret, code0.AsSpan(), expectedCounter: 0, lookAheadWindow: 5, subjectKey: "hw-1");
      await Assert.That(v0.Failed).IsFalse();
      await Assert.That(v0.Success).IsEqualTo(1L);

      var v3 = totp.VerifyHotp(rfcSecret, code3.AsSpan(), expectedCounter: v0.Success, lookAheadWindow: 5, subjectKey: "hw-1");
      await Assert.That(v3.Failed).IsFalse();
      await Assert.That(v3.Success).IsEqualTo(4L);

      var replayOld = totp.VerifyHotp(rfcSecret, code3.AsSpan(), expectedCounter: v3.Success, lookAheadWindow: 5, subjectKey: "hw-1");
      await Assert.That(replayOld.Failed).IsTrue();
      await Assert.That(replayOld.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);

      var fail2 = totp.VerifyHotp(rfcSecret, "000000".AsSpan(), expectedCounter: 4, lookAheadWindow: 5, subjectKey: "hw-1");
      var fail3 = totp.VerifyHotp(rfcSecret, "000000".AsSpan(), expectedCounter: 4, lookAheadWindow: 5, subjectKey: "hw-1");
      await Assert.That(fail2.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
      await Assert.That(fail3.Error.Code).IsEqualTo(TokenErrorCode.LockedOut);

      var badOpts = totp.VerifyTotp(rfcSecret, "123456".AsSpan(), options: new TotpOptions { MaxFailedAttempts = -1 });
      await Assert.That(badOpts.Failed).IsTrue();
      await Assert.That(badOpts.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act", clock);
      var actions = new ActionTokenService(sym, new InMemoryOneTimeTokenConsumptionStore(clock), timeProvider: clock);

      var badMaxUses = actions.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "u1",
         SingleUse = false,
         MaxUses = 0
      });
      await Assert.That(badMaxUses.Failed).IsTrue();
      await Assert.That(badMaxUses.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var badPurposeValidate = actions.Validate("bsk_act.e.act-v1.abc".AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = (ActionTokenPurpose)200
      });
      await Assert.That(badPurposeValidate.Failed).IsTrue();
      await Assert.That(badPurposeValidate.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
   }
}
