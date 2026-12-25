using System.Text;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class PasetoTokenServiceTests
{
   [Test]
   public async Task AllFourPasetoModesRoundTripWithImplicitAssertionsKeyRotationTamperDetectionAndRevocation()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "paseto", clock);
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.GenerateKey("p384-v1", AsymmetricKeyAlgorithm.EcdsaP384);
      asym.GenerateKey("ed25519-v1", AsymmetricKeyAlgorithm.Ed25519);

      var rev = new InMemoryTokenRevocationProvider(clock);
      var svc = new PasetoTokenService(sym, asym, rev, timeProvider: clock);
      var assertion = Encoding.UTF8.GetBytes("tenant-7|device-alpha");

      (PasetoVersion Version, PasetoPurpose Purpose)[] modes =
      [
         (PasetoVersion.V3, PasetoPurpose.Local),
         (PasetoVersion.V3, PasetoPurpose.Public),
         (PasetoVersion.V4, PasetoPurpose.Local),
         (PasetoVersion.V4, PasetoPurpose.Public)
      ];

      var issuedTokens = new List<string>(4);

      for (var i = 0; i < modes.Length; i++)
      {
         var issued = svc.Issue(new PasetoIssueRequest
         {
            Version = modes[i].Version,
            Purpose = modes[i].Purpose,
            Subject = "user-7",
            Issuer = "https://auth.beskar.dev",
            Audience = "billing-api",
            TenantId = "tenant-7",
            Scopes = ["billing:read", "billing:refund"],
            Roles = ["Operator"],
            ImplicitAssertion = assertion,
            Lifetime = TimeSpan.FromMinutes(10)
         });

         await Assert.That(issued.Failed).IsFalse();
         issuedTokens.Add(issued.Success!);
      }

      sym.RotateRandom(32, "paseto");
      asym.GenerateKey("p384-v2", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);
      asym.GenerateKey("ed25519-v2", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      for (var i = 0; i < issuedTokens.Count; i++)
      {
         var token = issuedTokens[i];

         var wrongAssertion = svc.Validate(token.AsSpan(), new PasetoValidationOptions
         {
            ImplicitAssertion = Encoding.UTF8.GetBytes("tenant-7|wrong-device")
         });
         await Assert.That(wrongAssertion.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

         var tamperedChars = token.ToCharArray();
         var bodyIdx = token.IndexOf('.', 10) - 2;
         tamperedChars[bodyIdx] = tamperedChars[bodyIdx] == 'A' ? 'B' : 'A';
         var tampered = svc.Validate(tamperedChars, new PasetoValidationOptions
         {
            ImplicitAssertion = assertion
         });
         await Assert.That(tampered.Failed).IsTrue();

         var ok = svc.Validate(token.AsSpan(), new PasetoValidationOptions
         {
            ExpectedIssuer = "https://auth.beskar.dev",
            ExpectedAudience = "billing-api",
            RequiredScopes = ["billing:refund"],
            ImplicitAssertion = assertion
         });
         await Assert.That(ok.Failed).IsFalse();
         await Assert.That(ok.Success!.Subject).IsEqualTo("user-7");
         await Assert.That(ok.Success.Version).IsEqualTo(modes[i].Version);
         await Assert.That(ok.Success.Purpose).IsEqualTo(modes[i].Purpose);

         rev.Revoke(ok.Success.TokenId!, ok.Success.ExpiresAtUtc!.Value);
         var revokedCheck = svc.Validate(token.AsSpan(), new PasetoValidationOptions
         {
            ImplicitAssertion = assertion
         });
         await Assert.That(revokedCheck.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      }

      var disallowedVersion = svc.Validate(issuedTokens[0].AsSpan(), new PasetoValidationOptions
      {
         AllowedVersions = [PasetoVersion.V4],
         ImplicitAssertion = assertion
      });
      await Assert.That(disallowedVersion.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedVersion);
   }
}
