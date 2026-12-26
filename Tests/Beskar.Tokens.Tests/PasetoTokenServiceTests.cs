using System.Globalization;
using System.Security.Cryptography;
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

   [Test]
   public async Task RevokedPasetoRemainsRejectedThroughoutClockSkewWindow()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "p4", clock);
      var rev = new InMemoryTokenRevocationProvider(clock);
      var svc = new PasetoTokenService(sym, revocationProvider: rev, timeProvider: clock);

      var token = svc.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user-paseto-skew",
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      var ok = svc.Validate(token.AsSpan()).Success!;
      rev.Revoke(ok.TokenId!, ok.ExpiresAtUtc!.Value);

      clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(15));
      var insideSkew = svc.Validate(token.AsSpan(), new PasetoValidationOptions { ClockSkew = TimeSpan.FromSeconds(30) });
      await Assert.That(insideSkew.Failed).IsTrue();
      await Assert.That(insideSkew.Error.Code).IsEqualTo(TokenErrorCode.Revoked);

      clock.Advance(TimeSpan.FromSeconds(15));
      var pastSkew = svc.Validate(token.AsSpan(), new PasetoValidationOptions { ClockSkew = TimeSpan.FromSeconds(30) });
      await Assert.That(pastSkew.Failed).IsTrue();
      await Assert.That(pastSkew.Error.Code).IsEqualTo(TokenErrorCode.Expired);
   }

   [Test]
   public async Task PasetoLocalRequiresExact32ByteKeyAndRejectsEmptyFooterKeyIdAndDualScopes()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      using var oversizedSym = InMemorySymmetricTokenKeyProvider.CreateRandom(64, "oversized", clock);
      var oversizedSvc = new PasetoTokenService(oversizedSym, timeProvider: clock);

      var issueV4 = oversizedSvc.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user-1"
      });
      var issueV3 = oversizedSvc.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Local,
         Subject = "user-1"
      });

      await Assert.That(issueV4.Failed).IsTrue();
      await Assert.That(issueV4.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
      await Assert.That(issueV3.Failed).IsTrue();
      await Assert.That(issueV3.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      var key32 = new byte[32];
      RandomNumberGenerator.Fill(key32);
      var nonce32 = new byte[32];
      RandomNumberGenerator.Fill(nonce32);
      using var validSym = new InMemorySymmetricTokenKeyProvider(clock);
      validSym.AddOrRotateKey("k1", key32, makeActive: true);
      var validSvc = new PasetoTokenService(validSym, timeProvider: clock);

      var expIso = clock.GetUtcNow().AddMinutes(10).ToString("O", CultureInfo.InvariantCulture);
      var emptyKidToken = PasetoTokenService.EncryptV4LocalRaw(
         key32,
         nonce32,
         Encoding.UTF8.GetBytes($"{{\"sub\":\"u1\",\"exp\":\"{expIso}\"}}"),
         "{\"kid\":\"\"}"u8,
         ReadOnlySpan<byte>.Empty);
      var emptyKidRes = validSvc.Validate(emptyKidToken.AsSpan());
      await Assert.That(emptyKidRes.Failed).IsTrue();
      await Assert.That(emptyKidRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidFooter);

      var keylessToken = validSvc.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "u1",
         EmbedKeyIdInFooter = false
      }).Success!;
      var requireKidRes = validSvc.Validate(keylessToken.AsSpan(), new PasetoValidationOptions { RequireKeyId = true });
      await Assert.That(requireKidRes.Failed).IsTrue();
      await Assert.That(requireKidRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidFooter);

      var dualScopeToken = PasetoTokenService.EncryptV4LocalRaw(
         key32,
         nonce32,
         Encoding.UTF8.GetBytes($"{{\"sub\":\"u1\",\"scope\":\"read\",\"scp\":[\"admin\"],\"exp\":\"{expIso}\"}}"),
         "{\"kid\":\"k1\"}"u8,
         ReadOnlySpan<byte>.Empty);
      var dualScopeRes = validSvc.Validate(dualScopeToken.AsSpan());
      await Assert.That(dualScopeRes.Failed).IsTrue();
      await Assert.That(dualScopeRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
   }
}
