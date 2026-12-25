using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Permissions.DependencyInjection;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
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

public sealed class MLDsaPostQuantumJwtTests
{
   [Test]
   public async Task IssuesAndVerifiesMLDsa44MLDsa65AndMLDsa87JwtsWithExactJwsWireHeaders()
   {
      if (!MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      using var keys = new InMemoryAsymmetricTokenKeyProvider(clock);
      keys.GenerateKey("pqc-44", AsymmetricKeyAlgorithm.MLDsa44, makeActive: true);
      keys.GenerateKey("pqc-65", AsymmetricKeyAlgorithm.MLDsa65, makeActive: true);
      keys.GenerateKey("pqc-87", AsymmetricKeyAlgorithm.MLDsa87, makeActive: true);

      var jwt = new JwtTokenService(asymmetricKeyProvider: keys, timeProvider: clock);

      (JwtAlgorithm Alg, string ExpectedWire, string ExpectedKid)[] cases =
      [
         (JwtAlgorithm.MLDsa44, "ML-DSA-44", "pqc-44"),
         (JwtAlgorithm.MLDsa65, "ML-DSA-65", "pqc-65"),
         (JwtAlgorithm.MLDsa87, "ML-DSA-87", "pqc-87")
      ];

      for (var i = 0; i < cases.Length; i++)
      {
         var (alg, expectedWire, expectedKid) = cases[i];
         var issued = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = alg,
            Subject = "user:pqc",
            Issuer = "https://pqc.beskar.dev",
            Audiences = ["vault-api"],
            TenantId = "acme",
            Roles = ["Admin"],
            Scopes = ["vault:read", "vault:write"],
            PermissionMask = "m1.Aw",
            Lifetime = TimeSpan.FromMinutes(15)
         });

         await Assert.That(issued.Failed).IsFalse();
         var token = issued.Success!;

         var firstDot = token.IndexOf('.');
         var headerSegment = token[..firstDot];
         var headerBytes = new byte[256];
         StrictBase64Url.TryDecodeFromChars(headerSegment.AsSpan(), headerBytes, out var headerLen);
         var headerJson = Encoding.UTF8.GetString(headerBytes, 0, headerLen);
         await Assert.That(headerJson.Contains($"\"alg\":\"{expectedWire}\"", StringComparison.Ordinal)).IsTrue();

         var peek = jwt.PeekHeader(token.AsSpan());
         await Assert.That(peek.Failed).IsFalse();
         await Assert.That(peek.Success.Algorithm).IsEqualTo(alg);
         await Assert.That(peek.Success.KeyId).IsEqualTo(expectedKid);

         var validated = jwt.Validate(token.AsSpan(), new JwtValidationOptions
         {
            AllowedAlgorithms = [alg],
            ExpectedIssuer = "https://pqc.beskar.dev",
            ExpectedAudience = "vault-api"
         });

         await Assert.That(validated.Failed).IsFalse();
         await Assert.That(validated.Success!.Subject).IsEqualTo("user:pqc");
         await Assert.That(validated.Success!.VerifiedKeyId).IsEqualTo(expectedKid);
         await Assert.That(validated.Success!.PermissionMask).IsEqualTo("m1.Aw");

         var chars = token.ToCharArray();
         chars[^2] = chars[^2] == 'A' ? 'B' : 'A';
         var tampered = new string(chars);

         var tamperedRes = jwt.Validate(tampered.AsSpan(), new JwtValidationOptions
         {
            AllowedAlgorithms = [alg],
            ExpectedIssuer = "https://pqc.beskar.dev",
            ExpectedAudience = "vault-api"
         });

         await Assert.That(tamperedRes.Failed).IsTrue();
         await Assert.That(tamperedRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
      }
   }

   [Test]
   public async Task ExportsAndImportsAkpJwksForAllMLDsaParameterSetsAcrossIndependentVerifiers()
   {
      if (!MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      using var issuerKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      issuerKeys.GenerateKey("akp-44", AsymmetricKeyAlgorithm.MLDsa44);
      issuerKeys.GenerateKey("akp-65", AsymmetricKeyAlgorithm.MLDsa65);
      issuerKeys.GenerateKey("akp-87", AsymmetricKeyAlgorithm.MLDsa87);

      var issuerJwt = new JwtTokenService(asymmetricKeyProvider: issuerKeys, timeProvider: clock);
      var jwksJson = issuerJwt.ExportJwksJson();

      await Assert.That(jwksJson.Contains("\"kty\":\"AKP\"", StringComparison.Ordinal)).IsTrue();
      await Assert.That(jwksJson.Contains("\"alg\":\"ML-DSA-44\"", StringComparison.Ordinal)).IsTrue();
      await Assert.That(jwksJson.Contains("\"alg\":\"ML-DSA-65\"", StringComparison.Ordinal)).IsTrue();
      await Assert.That(jwksJson.Contains("\"alg\":\"ML-DSA-87\"", StringComparison.Ordinal)).IsTrue();
      await Assert.That(jwksJson.Contains("\"pub\":\"", StringComparison.Ordinal)).IsTrue();

      using var verifierKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      var importRes = verifierKeys.ImportJwksJson(jwksJson.AsSpan());

      await Assert.That(importRes.Failed).IsFalse();
      await Assert.That(importRes.Success).IsEqualTo(3);

      var verifierJwt = new JwtTokenService(asymmetricKeyProvider: verifierKeys, timeProvider: clock);

      JwtAlgorithm[] algs = [JwtAlgorithm.MLDsa44, JwtAlgorithm.MLDsa65, JwtAlgorithm.MLDsa87];

      for (var i = 0; i < algs.Length; i++)
      {
         var tok = issuerJwt.Issue(new JwtIssueRequest
         {
            Algorithm = algs[i],
            Subject = "svc:fed",
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         var verify = verifierJwt.Validate(tok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [algs[i]] });
         await Assert.That(verify.Failed).IsFalse();
         await Assert.That(verify.Success!.Subject).IsEqualTo("svc:fed");
      }

      var signAttemptOnPublicOnly = verifierJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa65,
         KeyId = "akp-65",
         Subject = "attacker",
         Lifetime = TimeSpan.FromMinutes(5)
      });

      await Assert.That(signAttemptOnPublicOnly.Failed).IsTrue();
      await Assert.That(signAttemptOnPublicOnly.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
   }

   [Test]
   public async Task ZeroDowntimeMLDsaKeyRotationRevocationAndRevokedKeyIdBlocking()
   {
      if (!MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      using var keys = new InMemoryAsymmetricTokenKeyProvider(clock);
      keys.GenerateKey("mldsa-v1", AsymmetricKeyAlgorithm.MLDsa65, makeActive: true);

      var jwt = new JwtTokenService(asymmetricKeyProvider: keys, timeProvider: clock);
      var tokV1 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa65,
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      keys.GenerateKey("mldsa-v2", AsymmetricKeyAlgorithm.MLDsa65, makeActive: true);
      var tokV2 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa65,
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var opts = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.MLDsa65] };

      var v1Before = jwt.Validate(tokV1.AsSpan(), opts);
      var v2Before = jwt.Validate(tokV2.AsSpan(), opts);
      var jwksBoth = jwt.ExportJwksJson();

      await Assert.That(v1Before.Failed).IsFalse();
      await Assert.That(v1Before.Success!.VerifiedKeyId).IsEqualTo("mldsa-v1");
      await Assert.That(v2Before.Failed).IsFalse();
      await Assert.That(v2Before.Success!.VerifiedKeyId).IsEqualTo("mldsa-v2");
      await Assert.That(jwksBoth.Contains("mldsa-v1", StringComparison.Ordinal)).IsTrue();
      await Assert.That(jwksBoth.Contains("mldsa-v2", StringComparison.Ordinal)).IsTrue();

      await Assert.That(keys.RevokeKey("mldsa-v1")).IsTrue();

      var v1After = jwt.Validate(tokV1.AsSpan(), opts);
      var v2After = jwt.Validate(tokV2.AsSpan(), opts);
      var jwksAfter = jwt.ExportJwksJson();

      await Assert.That(v1After.Failed).IsTrue();
      await Assert.That(v1After.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);
      await Assert.That(v2After.Failed).IsFalse();
      await Assert.That(jwksAfter.Contains("mldsa-v1", StringComparison.Ordinal)).IsFalse();
      await Assert.That(jwksAfter.Contains("mldsa-v2", StringComparison.Ordinal)).IsTrue();

      var reuseThrew = false;

      try
      {
         keys.GenerateKey("mldsa-v1", AsymmetricKeyAlgorithm.MLDsa65);
      }
      catch (InvalidOperationException)
      {
         reuseThrew = true;
      }

      await Assert.That(reuseThrew).IsTrue();
   }

   [Test]
   public async Task ImportsMLDsaFrom32ByteSeedRawPublicKeyAndPkcs8SpkiPem()
   {
      if (!MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      var seed = new byte[32];

      for (var i = 0; i < seed.Length; i++)
      {
         seed[i] = (byte)(i * 7 + 3);
      }

      using var providerA = new InMemoryAsymmetricTokenKeyProvider(clock);
      using var providerB = new InMemoryAsymmetricTokenKeyProvider(clock);

      var infoA = providerA.ImportMLDsaSeed("seed-65", AsymmetricKeyAlgorithm.MLDsa65, seed);
      var infoB = providerB.ImportMLDsaSeed("seed-65", AsymmetricKeyAlgorithm.MLDsa65, seed);

      await Assert.That(infoA.PublicKeyBytes.AsSpan().SequenceEqual(infoB.PublicKeyBytes)).IsTrue();

      using var rawPubVerifier = new InMemoryAsymmetricTokenKeyProvider(clock);
      rawPubVerifier.ImportMLDsaPublicKey("seed-65", AsymmetricKeyAlgorithm.MLDsa65, infoA.PublicKeyBytes);

      var jwtIssuer = new JwtTokenService(asymmetricKeyProvider: providerA, timeProvider: clock);
      var jwtRawVerifier = new JwtTokenService(asymmetricKeyProvider: rawPubVerifier, timeProvider: clock);

      var tok = jwtIssuer.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa65,
         Subject = "deterministic-user",
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      var verifyRaw = jwtRawVerifier.Validate(tok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.MLDsa65] });
      await Assert.That(verifyRaw.Failed).IsFalse();

      using var nativeKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
      var privatePem = nativeKey.ExportPkcs8PrivateKeyPem();
      var publicPem = nativeKey.ExportSubjectPublicKeyInfoPem();

      using var pemSigner = new InMemoryAsymmetricTokenKeyProvider(clock);
      using var pemVerifier = new InMemoryAsymmetricTokenKeyProvider(clock);

      pemSigner.ImportMLDsaPem("pem-87", privatePem.AsSpan());
      pemVerifier.ImportMLDsaPem("pem-87", publicPem.AsSpan());

      var pemIssuerJwt = new JwtTokenService(asymmetricKeyProvider: pemSigner, timeProvider: clock);
      var pemVerifierJwt = new JwtTokenService(asymmetricKeyProvider: pemVerifier, timeProvider: clock);

      var pemTok = pemIssuerJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa87,
         Subject = "pem-user",
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      var pemVerify = pemVerifierJwt.Validate(pemTok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.MLDsa87] });
      await Assert.That(pemVerify.Failed).IsFalse();
      await Assert.That(pemVerify.Success!.Subject).IsEqualTo("pem-user");
   }

   [Test]
   public async Task RejectsAlgorithmConfusionWrongParameterSetMalformedAkpJwkAndShortSignature()
   {
      if (!MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      using var keys = new InMemoryAsymmetricTokenKeyProvider(clock);
      keys.GenerateKey("only-65", AsymmetricKeyAlgorithm.MLDsa65, makeActive: true);

      var jwt = new JwtTokenService(asymmetricKeyProvider: keys, timeProvider: clock);
      var tok65 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa65,
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var defaultOptionsRes = jwt.Validate(tok65.AsSpan());
      await Assert.That(defaultOptionsRes.Failed).IsTrue();
      await Assert.That(defaultOptionsRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      var wrongAlgSign = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.MLDsa87,
         KeyId = "only-65",
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(10)
      });
      await Assert.That(wrongAlgSign.Failed).IsTrue();
      await Assert.That(wrongAlgSign.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      var dot2 = tok65.LastIndexOf('.');
      var shortSigToken = tok65[..(dot2 + 1)] + Convert.ToBase64String(new byte[64]).TrimEnd('=').Replace('+', '-').Replace('/', '_');
      var shortSigRes = jwt.Validate(shortSigToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.MLDsa65] });
      await Assert.That(shortSigRes.Failed).IsTrue();
      await Assert.That(shortSigRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var malformedAkpJwks = "{\"keys\":[{\"kty\":\"AKP\",\"use\":\"sig\",\"kid\":\"bad-akp\",\"alg\":\"ML-DSA-65\",\"pub\":\"AAAA\"}]}";
      var importBad = keys.ImportJwksJson(malformedAkpJwks.AsSpan());
      await Assert.That(importBad.Failed).IsTrue();
      await Assert.That(importBad.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
   }

   [Test]
   public async Task LiveAspNetCoreMinimalApiAuthenticatesMLDsa65BearerAndServesAkpJwks()
   {
      if (!MLDsa.IsSupported)
      {
         return;
      }

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddBeskarTokens();
      builder.Services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      await using var app = builder.Build();

      var asymKeys = (InMemoryAsymmetricTokenKeyProvider)app.Services.GetRequiredService<IAsymmetricTokenKeyProvider>();
      asymKeys.GenerateKey("pqc-http-v1", AsymmetricKeyAlgorithm.MLDsa65, makeActive: true);

      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         RejectInvalidCredentialsImmediately = true,
         JwtValidation = new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.MLDsa65],
            ExpectedIssuer = "https://pqc-http.local",
            ExpectedAudience = "pqc-api"
         }
      });

      app.MapBeskarJwks();

      app.MapGet("/pqc/orders", static (HttpContext ctx) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(auth.SubjectId ?? string.Empty);
      }).RequirePermissions(TestApiPermissionMask.OrdersRead);

      await app.StartAsync();

      try
      {
         var jwtService = app.Services.GetRequiredService<IJwtTokenService>();
         var token = jwtService.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.MLDsa65,
            Subject = "pqc-caller",
            Issuer = "https://pqc-http.local",
            Audiences = ["pqc-api"],
            TenantId = "acme",
            Roles = ["Reader"],
            Lifetime = TimeSpan.FromMinutes(10)
         }).Success!;

         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

         using var jwksResp = await client.GetAsync("/.well-known/jwks.json");
         var jwksJson = await jwksResp.Content.ReadAsStringAsync();

         await Assert.That(jwksResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(jwksJson.Contains("\"kty\":\"AKP\"", StringComparison.Ordinal)).IsTrue();
         await Assert.That(jwksJson.Contains("\"alg\":\"ML-DSA-65\"", StringComparison.Ordinal)).IsTrue();

         using var verifierKeys = new InMemoryAsymmetricTokenKeyProvider();
         var imported = verifierKeys.ImportJwksJson(jwksJson.AsSpan());
         await Assert.That(imported.Failed).IsFalse();

         var externalVerifier = new JwtTokenService(asymmetricKeyProvider: verifierKeys);
         var externalCheck = externalVerifier.Validate(token.AsSpan(), new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.MLDsa65],
            ExpectedIssuer = "https://pqc-http.local",
            ExpectedAudience = "pqc-api"
         });
         await Assert.That(externalCheck.Failed).IsFalse();

         using var req = new HttpRequestMessage(HttpMethod.Get, "/pqc/orders");
         req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
         using var resp = await client.SendAsync(req);
         var body = await resp.Content.ReadAsStringAsync();

         await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(body).IsEqualTo("pqc-caller");
      }
      finally
      {
         await app.StopAsync();
      }
   }
}
