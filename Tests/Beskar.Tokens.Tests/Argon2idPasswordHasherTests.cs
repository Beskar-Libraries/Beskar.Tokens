using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Secrets.DependencyInjection;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class Argon2idPasswordHasherTests
{
   [Test]
   public async Task Rfc9106Section5OfficialTestVectorsMatchArgon2dArgon2iAndArgon2idBitForBit()
   {
      var password = new byte[32];
      var salt = new byte[16];
      var secret = new byte[8];
      var associatedData = new byte[12];
      Array.Fill(password, (byte)0x01);
      Array.Fill(salt, (byte)0x02);
      Array.Fill(secret, (byte)0x03);
      Array.Fill(associatedData, (byte)0x04);

      var outD = new byte[32];
      var outI = new byte[32];
      var outId = new byte[32];

      Argon2.DeriveKey(Argon2Type.Argon2d, password, salt, secret, associatedData, iterations: 3, memorySizeKiB: 32, parallelism: 4, outD);
      Argon2.DeriveKey(Argon2Type.Argon2i, password, salt, secret, associatedData, iterations: 3, memorySizeKiB: 32, parallelism: 4, outI);
      Argon2.DeriveKey(Argon2Type.Argon2id, password, salt, secret, associatedData, iterations: 3, memorySizeKiB: 32, parallelism: 4, outId);

      await Assert.That(Convert.ToHexStringLower(outD))
         .IsEqualTo("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb");
      await Assert.That(Convert.ToHexStringLower(outI))
         .IsEqualTo("c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");
      await Assert.That(Convert.ToHexStringLower(outId))
         .IsEqualTo("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

      var longTag = new byte[96];
      Argon2.DeriveKey(Argon2Type.Argon2id, password, salt, [], [], iterations: 1, memorySizeKiB: 16, parallelism: 1, longTag);
      await Assert.That(longTag.Any(static b => b != 0)).IsTrue();
   }

   [Test]
   public async Task HashAndVerifyRoundTripEnforcesOwaspDefaultsAssociatedDataUnicodeNfcAndDoSCeilings()
   {
      var owaspHasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.OwaspInteractive);
      var aadUser1 = "acct:user-1"u8.ToArray();
      var aadUser2 = "acct:user-2"u8.ToArray();

      var hashRes = owaspHasher.HashPassword("Beskar#2026!".AsSpan(), aadUser1);
      await Assert.That(hashRes.Failed).IsFalse();
      var phc = hashRes.Success!;
      await Assert.That(phc.StartsWith("$argon2id$v=19$m=19456,t=2,p=1$", StringComparison.Ordinal)).IsTrue();

      var valid = owaspHasher.VerifyPassword("Beskar#2026!".AsSpan(), phc.AsSpan(), aadUser1);
      var wrongPw = owaspHasher.VerifyPassword("Wrong#2026!".AsSpan(), phc.AsSpan(), aadUser1);
      var wrongAad = owaspHasher.VerifyPassword("Beskar#2026!".AsSpan(), phc.AsSpan(), aadUser2);

      await Assert.That(valid.Status).IsEqualTo(PasswordVerificationStatus.Success);
      await Assert.That(valid.IsValid).IsTrue();
      await Assert.That(valid.NeedsRehash).IsFalse();
      await Assert.That(wrongPw.IsValid).IsFalse();
      await Assert.That(wrongAad.IsValid).IsFalse();

      var fastHasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var nfcHash = fastHasher.HashPassword("caf\u00E9-secret".AsSpan()).Success!;
      var nfdVerify = fastHasher.VerifyPassword("cafe\u0301-secret".AsSpan(), nfcHash.AsSpan());
      await Assert.That(nfdVerify.IsValid).IsTrue();

      var oversizedPw = new string('x', 1025);
      var oversizedRes = fastHasher.HashPassword(oversizedPw.AsSpan());
      await Assert.That(oversizedRes.Failed).IsTrue();
      await Assert.That(oversizedRes.Error.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);

      var validSaltB64 = Convert.ToBase64String(new byte[16]).TrimEnd('=');
      var validHashB64 = Convert.ToBase64String(new byte[32]).TrimEnd('=');
      string[] malformedAndDosHashes =
      [
         $"$argon2id$v=19$m=9999999,t=2,p=1${validSaltB64}${validHashB64}",
         $"$argon2id$v=19$m=64,t=999,p=1${validSaltB64}${validHashB64}",
         $"$argon2id$v=19$m=64,t=2,p=64${validSaltB64}${validHashB64}",
         $"$argon2id$v=18$m=64,t=2,p=1${validSaltB64}${validHashB64}",
         $"$argon2id$v=19$m=64,m=64,t=2,p=1${validSaltB64}${validHashB64}",
         $"$argon2id$v=19$m=64,t=2,p=1,evil=1${validSaltB64}${validHashB64}",
         $"$argon2id$v=19$m=64,t=2,p=1${validSaltB64}==${validHashB64}=",
         $"$argon2id$v=19$m=64,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAAB${validHashB64}"
      ];

      for (var i = 0; i < malformedAndDosHashes.Length; i++)
      {
         var rejected = fastHasher.VerifyPassword("any".AsSpan(), malformedAndDosHashes[i].AsSpan());
         await Assert.That(rejected.IsValid).IsFalse();
      }
   }

   [Test]
   public async Task RotatableServerPepperTriggersNeedsRehashAndRevocationFailsClosed()
   {
      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      var hasher = new Argon2idPasswordHasher(pepper, PasswordHasherOptions.Testing);

      var hashV1 = hasher.HashPassword("S3cur3!Pass".AsSpan()).Success!;
      await Assert.That(hashV1.Contains(",kid=pep_v1$", StringComparison.Ordinal)).IsTrue();

      var verifyV1 = hasher.VerifyPassword("S3cur3!Pass".AsSpan(), hashV1.AsSpan());
      await Assert.That(verifyV1.Status).IsEqualTo(PasswordVerificationStatus.Success);
      await Assert.That(verifyV1.PepperKeyId).IsEqualTo("pep_v1");

      pepper.Rotate("pep_v2");

      var verifyAfterRotate = hasher.VerifyPassword("S3cur3!Pass".AsSpan(), hashV1.AsSpan());
      await Assert.That(verifyAfterRotate.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);
      await Assert.That(verifyAfterRotate.IsValid).IsTrue();
      await Assert.That(verifyAfterRotate.NeedsRehash).IsTrue();
      await Assert.That(hasher.NeedsRehash(hashV1.AsSpan())).IsTrue();

      var hashV2 = hasher.HashPassword("S3cur3!Pass".AsSpan()).Success!;
      await Assert.That(hashV2.Contains(",kid=pep_v2$", StringComparison.Ordinal)).IsTrue();
      await Assert.That(hasher.VerifyPassword("S3cur3!Pass".AsSpan(), hashV2.AsSpan()).Status).IsEqualTo(PasswordVerificationStatus.Success);

      pepper.RevokeKey("pep_v1");
      var verifyRevoked = hasher.VerifyPassword("S3cur3!Pass".AsSpan(), hashV1.AsSpan());
      await Assert.That(verifyRevoked.IsValid).IsFalse();
      await Assert.That(verifyRevoked.Error?.Code).IsEqualTo(TokenErrorCode.KeyRevoked);

      var unpepperedHasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var legacyUnpeppered = unpepperedHasher.HashPassword("Legacy!Pass".AsSpan()).Success!;

      var upgradeUnpeppered = hasher.VerifyPassword("Legacy!Pass".AsSpan(), legacyUnpeppered.AsSpan());
      await Assert.That(upgradeUnpeppered.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);

      var strictPepperHasher = new Argon2idPasswordHasher(
         pepper,
         PasswordHasherOptions.Testing with { AllowUnpepperedVerification = false });
      var rejectedUnpeppered = strictPepperHasher.VerifyPassword("Legacy!Pass".AsSpan(), legacyUnpeppered.AsSpan());
      await Assert.That(rejectedUnpeppered.IsValid).IsFalse();
   }

   [Test]
   public async Task CostUpgradeAndLegacyPbkdf2MigrationReturnSuccessRehashNeeded()
   {
      var lowCostHasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var higherCostHasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with
         {
            MemorySizeKiB = 128,
            Iterations = 3,
            AllowLegacyPbkdf2Verification = true
         });

      var oldArgonHash = lowCostHasher.HashPassword("UpgradeMe!1".AsSpan()).Success!;
      var upgraded = higherCostHasher.VerifyPassword("UpgradeMe!1".AsSpan(), oldArgonHash.AsSpan());
      await Assert.That(upgraded.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);

      var salt = new byte[16];
      RandomNumberGenerator.Fill(salt);
      var pbkdf2Hash512 = new byte[32];
      var pbkdf2Hash256 = new byte[32];
      Rfc2898DeriveBytes.Pbkdf2("LegacyUser!9"u8, salt, pbkdf2Hash512, 10_000, HashAlgorithmName.SHA512);
      Rfc2898DeriveBytes.Pbkdf2("LegacyUser!9"u8, salt, pbkdf2Hash256, 10_000, HashAlgorithmName.SHA256);

      var phc512 = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha512, 10_000, salt, pbkdf2Hash512);
      var phc256 = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha256, 10_000, salt, pbkdf2Hash256);

      var res512 = higherCostHasher.VerifyPassword("LegacyUser!9".AsSpan(), phc512.AsSpan());
      var res256 = higherCostHasher.VerifyPassword("LegacyUser!9".AsSpan(), phc256.AsSpan());
      var wrong256 = higherCostHasher.VerifyPassword("WrongUser!9".AsSpan(), phc256.AsSpan());

      await Assert.That(res512.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);
      await Assert.That(res512.Algorithm).IsEqualTo(PasswordHashAlgorithm.Pbkdf2Sha512);
      await Assert.That(res256.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);
      await Assert.That(res256.Algorithm).IsEqualTo(PasswordHashAlgorithm.Pbkdf2Sha256);
      await Assert.That(wrong256.IsValid).IsFalse();

      var dosPbkdf2 = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha256, 5_000_000, salt, pbkdf2Hash256);
      var dosRes = higherCostHasher.VerifyPassword("LegacyUser!9".AsSpan(), dosPbkdf2.AsSpan());
      await Assert.That(dosRes.IsValid).IsFalse();
      await Assert.That(dosRes.Error?.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);

      var noPbkdf2Hasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with { AllowLegacyPbkdf2Verification = false });
      var disabledRes = noPbkdf2Hasher.VerifyPassword("LegacyUser!9".AsSpan(), phc512.AsSpan());
      await Assert.That(disabledRes.IsValid).IsFalse();
      await Assert.That(disabledRes.Error?.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);
   }

   [Test]
   public async Task BeskarSecretsKeyRingPepperIntegrationRotatesAndUpgradesViaDi()
   {
      using var keyRing = new InMemoryKeyRing();
      keyRing.CreateKey("pwd-pepper", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      var services = new ServiceCollection();
      services.AddSingleton<IKeyRing>(keyRing);
      services.AddBeskarTokens(passwordHasherOptions: PasswordHasherOptions.Testing);
      services.UseBeskarSecretsPasswordPepper("pwd-pepper", KeyPurpose.SymmetricSigning);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var hasher = provider.GetRequiredService<IPasswordHasher>();
      var aad = "acct:usr-42"u8.ToArray();

      var hashV1 = hasher.HashPassword("VaultSecret#1".AsSpan(), aad).Success!;
      await Assert.That(hashV1.Contains(",kid=pwd-pepper:v1$", StringComparison.Ordinal)).IsTrue();
      await Assert.That(hasher.VerifyPassword("VaultSecret#1".AsSpan(), hashV1.AsSpan(), aad).Status)
         .IsEqualTo(PasswordVerificationStatus.Success);

      keyRing.RotateKey("pwd-pepper");

      var afterRotate = hasher.VerifyPassword("VaultSecret#1".AsSpan(), hashV1.AsSpan(), aad);
      await Assert.That(afterRotate.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);
      await Assert.That(afterRotate.PepperKeyId).IsEqualTo("pwd-pepper:v1");

      var hashV2 = hasher.HashPassword("VaultSecret#1".AsSpan(), aad).Success!;
      await Assert.That(hashV2.Contains(",kid=pwd-pepper:v2$", StringComparison.Ordinal)).IsTrue();
      await Assert.That(hasher.VerifyPassword("VaultSecret#1".AsSpan(), hashV2.AsSpan(), aad).Status)
         .IsEqualTo(PasswordVerificationStatus.Success);

      hasher.VerifyDummy("unknown-user-password".AsSpan());
   }

   [Test]
   public async Task AuditSinkReceivesPasswordVerificationEventsAndShieldsSinkExceptions()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 9, 0, 0, TimeSpan.Zero));
      var capturingSink = new CapturingTokenAuditSink();
      var hasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing,
         auditSink: capturingSink,
         timeProvider: clock);

      const string secret = "Audit-Password-Check!77";
      var encoded = hasher.HashPassword(secret.AsSpan()).Success!;

      var ok = hasher.VerifyPassword(secret.AsSpan(), encoded.AsSpan());
      var bad = hasher.VerifyPassword("Wrong-Password!77".AsSpan(), encoded.AsSpan());

      await Assert.That(ok.IsValid).IsTrue();
      await Assert.That(bad.IsValid).IsFalse();

      var events = capturingSink.Snapshot();
      await Assert.That(events.Count).IsEqualTo(2);
      await Assert.That(events[0].Format).IsEqualTo(TokenFormat.PasswordHash);
      await Assert.That(events[0].Action).IsEqualTo(TokenAuditAction.PasswordVerified);
      await Assert.That(events[0].TimestampUtc).IsEqualTo(clock.GetUtcNow());
      await Assert.That(events[1].Format).IsEqualTo(TokenFormat.PasswordHash);
      await Assert.That(events[1].Action).IsEqualTo(TokenAuditAction.PasswordVerificationFailed);
      await Assert.That(events[1].Detail?.Contains(secret, StringComparison.Ordinal) ?? false).IsFalse();

      var throwingSink = new ThrowingTokenAuditSink();
      var shieldedHasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing,
         auditSink: throwingSink,
         timeProvider: clock);

      var shieldedOk = shieldedHasher.VerifyPassword(secret.AsSpan(), encoded.AsSpan());
      await Assert.That(shieldedOk.IsValid).IsTrue();
      await Assert.That(throwingSink.Count).IsEqualTo(1);
   }

   [Test]
   public async Task InMemoryPasswordPepperProviderRejectsReusingRevokedKeyIdentifier()
   {
      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      pepper.Rotate("pep_v2");
      pepper.RevokeKey("pep_v1");

      var threw = false;

      try
      {
         pepper.Rotate("pep_v1");
      }
      catch (InvalidOperationException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task VerifyDummyMatchesVerifyPasswordShortCircuitOnInvalidInputs()
   {
      using var innerPepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      var countingPepper = new CountingPasswordPepperProvider(innerPepper);
      var hasher = new Argon2idPasswordHasher(countingPepper, PasswordHasherOptions.Testing);

      var oversized = new string('x', PasswordHasherOptions.Testing.MaxPasswordLengthBytes + 1);
      var unpairedSurrogate = "abc\uD800def";
      var noncharacter = "abc\uFFFEdef";

      hasher.VerifyDummy(ReadOnlySpan<char>.Empty);
      hasher.VerifyDummy(oversized.AsSpan());
      hasher.VerifyDummy(unpairedSurrogate.AsSpan());
      hasher.VerifyDummy(noncharacter.AsSpan());

      await Assert.That(countingPepper.ActiveExportCount).IsEqualTo(0);

      hasher.VerifyDummy("ValidPassword!123".AsSpan());

      await Assert.That(countingPepper.ActiveExportCount).IsEqualTo(1);
   }

   [Test]
   public async Task PasswordOperationsReturnInvalidArgumentForUnicodeNoncharacters()
   {
      var hasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var validHash = hasher.HashPassword("ValidPass!42".AsSpan()).Success!;
      var noncharacterPassword = "pass\uFFFEword";

      var hashResult = hasher.HashPassword(noncharacterPassword.AsSpan());
      var verifyResult = hasher.VerifyPassword(noncharacterPassword.AsSpan(), validHash.AsSpan());

      await Assert.That(hashResult.Failed).IsTrue();
      await Assert.That(hashResult.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
      await Assert.That(verifyResult.IsValid).IsFalse();
      await Assert.That(verifyResult.Error?.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
   }

   [Test]
   public async Task InMemoryPasswordPepperProviderRejectsOverwritingActiveKeyDuringRotation()
   {
      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      var hasher = new Argon2idPasswordHasher(pepper, PasswordHasherOptions.Testing);
      var encoded = hasher.HashPassword("RotateGuard!99".AsSpan()).Success!;

      var threw = false;

      try
      {
         pepper.Rotate("pep_v1");
      }
      catch (InvalidOperationException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();

      var verify = hasher.VerifyPassword("RotateGuard!99".AsSpan(), encoded.AsSpan());
      await Assert.That(verify.IsValid).IsTrue();
   }

   private sealed class CountingPasswordPepperProvider(IPasswordPepperProvider inner) : IPasswordPepperProvider
   {
      private int _activeExportCount;

      public int ActiveExportCount => Volatile.Read(ref _activeExportCount);

      public VoidResult<TokenError> TryExportActivePepper(Span<byte> destination, out string keyId, out int bytesWritten)
      {
         Interlocked.Increment(ref _activeExportCount);
         return inner.TryExportActivePepper(destination, out keyId, out bytesWritten);
      }

      public VoidResult<TokenError> TryExportPepper(ReadOnlySpan<char> keyId, Span<byte> destination, out int bytesWritten)
         => inner.TryExportPepper(keyId, destination, out bytesWritten);
   }
}
