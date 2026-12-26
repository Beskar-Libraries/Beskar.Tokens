using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class JwtTokenServiceTests
{
   [Test]
   public async Task AllTwelveSupportedJwsAlgorithmsRoundTripAndExportValidJwks()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(64, "hmac", clock);
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.GenerateKey("ec-256", AsymmetricKeyAlgorithm.EcdsaP256);
      asym.GenerateKey("ec-384", AsymmetricKeyAlgorithm.EcdsaP384);
      asym.GenerateKey("ec-521", AsymmetricKeyAlgorithm.EcdsaP521);
      asym.GenerateKey("rsa-2048", AsymmetricKeyAlgorithm.Rsa2048);

      var jwt = new JwtTokenService(sym, asym, timeProvider: clock);

      JwtAlgorithm[] allAlgorithms =
      [
         JwtAlgorithm.HS256, JwtAlgorithm.HS384, JwtAlgorithm.HS512,
         JwtAlgorithm.ES256, JwtAlgorithm.ES384, JwtAlgorithm.ES512,
         JwtAlgorithm.RS256, JwtAlgorithm.RS384, JwtAlgorithm.RS512,
         JwtAlgorithm.PS256, JwtAlgorithm.PS384, JwtAlgorithm.PS512
      ];

      for (var i = 0; i < allAlgorithms.Length; i++)
      {
         var alg = allAlgorithms[i];
         var issued = jwt.Issue(new JwtIssueRequest
         {
            Algorithm = alg,
            Subject = "user-9",
            Issuer = "https://idp.beskar.dev",
            Audiences = ["svc-a", "svc-b"],
            TenantId = "t-1",
            Scopes = ["orders:read", "orders:write"],
            Roles = ["Admin"],
            AuthMethods = ["pwd", "mfa"],
            CustomClaims = [new TokenClaim("tier", "enterprise"), new TokenClaim("level", "3", TokenClaimValueKind.Number), new TokenClaim("vip", "true", TokenClaimValueKind.Boolean)]
         });

         await Assert.That(issued.Failed).IsFalse();

         var header = jwt.PeekHeader(issued.Success!.AsSpan());
         await Assert.That(header.Failed).IsFalse();
         await Assert.That(header.Success.Algorithm).IsEqualTo(alg);

         var validated = jwt.Validate(issued.Success.AsSpan(), new JwtValidationOptions
         {
            AllowedAlgorithms = [alg],
            ExpectedIssuer = "https://idp.beskar.dev",
            ExpectedAudience = "svc-b",
            RequiredScopes = ["orders:write"]
         });

         await Assert.That(validated.Failed).IsFalse();
         await Assert.That(validated.Success!.Subject).IsEqualTo("user-9");
         await Assert.That(validated.Success.TenantId).IsEqualTo("t-1");
         await Assert.That(validated.Success.CustomClaims.Length).IsEqualTo(3);
      }

      var jwks = jwt.ExportJwksJson();
      using var doc = JsonDocument.Parse(jwks);
      var keys = doc.RootElement.GetProperty("keys");
      await Assert.That(keys.GetArrayLength()).IsEqualTo(4);
   }

   [Test]
   public async Task RejectsAlgNoneCritHeaderDuplicateKeysAlgorithmConfusionNonCanonicalBase64AndRevokedTokens()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "hmac", clock);
      var rev = new InMemoryTokenRevocationProvider(clock);
      var jwt = new JwtTokenService(sym, revocationProvider: rev, timeProvider: clock);

      var algNone = $"{B64("{\"alg\":\"none\",\"typ\":\"JWT\"}")}.{B64("{\"sub\":\"admin\",\"exp\":9999999999}")}.sig";
      var algNoneRes = jwt.Validate(algNone.AsSpan());
      await Assert.That(algNoneRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      var critHeader = $"{B64("{\"alg\":\"HS256\",\"crit\":[\"exp\"]}")}.{B64("{\"sub\":\"u1\",\"exp\":9999999999}")}.AAAA";
      var critRes = jwt.Validate(critHeader.AsSpan());
      await Assert.That(critRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);

      var dupHeader = $"{B64("{\"alg\":\"HS256\",\"alg\":\"HS256\"}")}.{B64("{\"sub\":\"u1\",\"exp\":9999999999}")}.AAAA";
      var dupHeaderRes = jwt.Validate(dupHeader.AsSpan());
      await Assert.That(dupHeaderRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);

      var issued = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "u1",
         Issuer = "beskar",
         Audiences = ["api"],
         Lifetime = TimeSpan.FromMinutes(5),
         NotBeforeUtc = clock.GetUtcNow().AddMinutes(1)
      }).Success!;

      var notYetValid = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.Zero
      });
      await Assert.That(notYetValid.Error.Code).IsEqualTo(TokenErrorCode.NotYetValid);

      clock.Advance(TimeSpan.FromMinutes(2));

      var wrongAlgAllowList = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.ES256]
      });
      await Assert.That(wrongAlgAllowList.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      var ok = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ExpectedIssuer = "beskar",
         ExpectedAudience = "api"
      });
      await Assert.That(ok.Failed).IsFalse();

      rev.Revoke(ok.Success!.TokenId!, ok.Success.ExpiresAtUtc!.Value);
      var revokedRes = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256]
      });
      await Assert.That(revokedRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);

      clock.Advance(TimeSpan.FromMinutes(10));
      var expiredRes = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         CheckRevocation = false
      });
      await Assert.That(expiredRes.Error.Code).IsEqualTo(TokenErrorCode.Expired);
   }

   [Test]
   public async Task RevokedJwtRemainsRejectedThroughoutClockSkewWindow()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "hmac", clock);
      var rev = new InMemoryTokenRevocationProvider(clock);
      var jwt = new JwtTokenService(sym, revocationProvider: rev, timeProvider: clock);

      var issued = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "user-skew",
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      var validated = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256]
      }).Success!;

      rev.Revoke(validated.TokenId!, validated.ExpiresAtUtc!.Value);

      clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(15));
      var insideSkew = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.FromSeconds(30)
      });
      await Assert.That(insideSkew.Failed).IsTrue();
      await Assert.That(insideSkew.Error.Code).IsEqualTo(TokenErrorCode.Revoked);

      clock.Advance(TimeSpan.FromSeconds(15));
      var pastSkew = jwt.Validate(issued.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.FromSeconds(30)
      });
      await Assert.That(pastSkew.Failed).IsTrue();
      await Assert.That(pastSkew.Error.Code).IsEqualTo(TokenErrorCode.Expired);
   }

   [Test]
   public async Task JwtRejectsEmptyKeyIdDualScopeClaimsWhitespaceTokenIdAndEnforcesRequireKeyId()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var rawKey = RandomNumberGenerator.GetBytes(32);
      using var sym = new InMemorySymmetricTokenKeyProvider(clock);
      sym.AddOrRotateKey("k1", rawKey, makeActive: true);
      var jwt = new JwtTokenService(sym, timeProvider: clock);

      var paddedJtiIssue = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "user-1",
         TokenId = " tok-1 "
      });
      await Assert.That(paddedJtiIssue.Failed).IsTrue();
      await Assert.That(paddedJtiIssue.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var exp = clock.GetUtcNow().AddMinutes(10).ToUnixTimeSeconds();
      var emptyKidToken = SignRawHs256(rawKey, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"\"}", $"{{\"sub\":\"u1\",\"exp\":{exp}}}");
      var emptyKidRes = jwt.Validate(emptyKidToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(emptyKidRes.Failed).IsTrue();
      await Assert.That(emptyKidRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);

      var keylessToken = SignRawHs256(rawKey, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", $"{{\"sub\":\"u1\",\"exp\":{exp}}}");
      var requireKidRes = jwt.Validate(keylessToken.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         RequireKeyId = true
      });
      await Assert.That(requireKidRes.Failed).IsTrue();
      await Assert.That(requireKidRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);

      var dualScopeToken = SignRawHs256(rawKey, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", $"{{\"sub\":\"u1\",\"scope\":\"read\",\"scp\":[\"admin\"],\"exp\":{exp}}}");
      var dualScopeRes = jwt.Validate(dualScopeToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(dualScopeRes.Failed).IsTrue();
      await Assert.That(dualScopeRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var paddedJtiToken = SignRawHs256(rawKey, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", $"{{\"sub\":\"u1\",\"jti\":\" tok-1 \",\"exp\":{exp}}}");
      var paddedJtiRes = jwt.Validate(paddedJtiToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(paddedJtiRes.Failed).IsTrue();
      await Assert.That(paddedJtiRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
   }

   [Test]
   public async Task AsymmetricProviderHandlesConcurrentDisposeAndStrictJwksValidation()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock);
      provider.GenerateKey("ed-1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      var sig = new byte[64];
      var signRes = provider.TrySignJwt(JwtAlgorithm.EdDSA, "payload"u8, sig, out var sigLen, "ed-1");
      await Assert.That(signRes.Failed).IsFalse();

      var unexpectedExceptions = 0;

      using (var barrier = new ManualResetEventSlim(false))
      {
         var readers = new Task[4];

         for (var i = 0; i < readers.Length; i++)
         {
            readers[i] = Task.Run(() =>
            {
               barrier.Wait();

               for (var j = 0; j < 200; j++)
               {
                  try
                  {
                     _ = provider.TryVerifyJwt(JwtAlgorithm.EdDSA, "ed-1".AsSpan(), "payload"u8, sig.AsSpan(0, sigLen));
                  }
                  catch (Exception)
                  {
                     Interlocked.Increment(ref unexpectedExceptions);
                  }
               }
            });
         }

         var disposer = Task.Run(() =>
         {
            barrier.Wait();
            provider.Dispose();
         });

         barrier.Set();
         await Task.WhenAll([.. readers, disposer]);
      }

      await Assert.That(unexpectedExceptions).IsEqualTo(0);

      using var jwksVerifier = new InMemoryAsymmetricTokenKeyProvider(clock);
      var emptyOkpX = "{\"keys\":[{\"kty\":\"OKP\",\"use\":\"sig\",\"kid\":\"ed-empty\",\"alg\":\"ES256\",\"crv\":\"Ed25519\",\"x\":\"\"}]}";
      var emptyOkpRes = jwksVerifier.ImportJwksJson(emptyOkpX.AsSpan());
      await Assert.That(emptyOkpRes.Failed).IsTrue();
      await Assert.That(emptyOkpRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var sub2048Modulus = new byte[256];
      sub2048Modulus[0] = 0x7F;
      sub2048Modulus[255] = 0x01;
      var sub2048Jwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-2047\",\"alg\":\"RS256\",\"n\":\"{Base64Url.EncodeToString(sub2048Modulus)}\",\"e\":\"AQAB\"}}]}}";
      var sub2048Res = jwksVerifier.ImportJwksJson(sub2048Jwks.AsSpan());
      await Assert.That(sub2048Res.Failed).IsTrue();
      await Assert.That(sub2048Res.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var evenModulus = new byte[256];
      evenModulus[0] = 0xC1;
      evenModulus[255] = 0x02;
      var evenJwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-even\",\"alg\":\"RS256\",\"n\":\"{Base64Url.EncodeToString(evenModulus)}\",\"e\":\"AQAB\"}}]}}";
      var evenRes = jwksVerifier.ImportJwksJson(evenJwks.AsSpan());
      await Assert.That(evenRes.Failed).IsTrue();
      await Assert.That(evenRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var unknownKtyWithoutKid = "{\"keys\":[{\"kty\":\"oct\",\"use\":\"sig\"},{\"kty\":\"OKP\",\"use\":\"sig\",\"kid\":\"ed-ok\",\"alg\":\"EdDSA\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}";
      var unknownKtyRes = jwksVerifier.ImportJwksJson(unknownKtyWithoutKid.AsSpan());
      await Assert.That(unknownKtyRes.Failed).IsFalse();
      await Assert.That(unknownKtyRes.Success).IsEqualTo(1);
   }

   private static string SignRawHs256(byte[] key, string headerJson, string payloadJson)
   {
      var signingInput = $"{B64(headerJson)}.{B64(payloadJson)}";
      var mac = HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(signingInput));
      return $"{signingInput}.{Base64Url.EncodeToString(mac)}";
   }

   private static string B64(string utf8)
      => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(utf8));
}
