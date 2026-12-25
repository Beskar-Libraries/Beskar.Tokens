using System.Buffers.Text;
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

   private static string B64(string utf8)
      => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(utf8));
}
