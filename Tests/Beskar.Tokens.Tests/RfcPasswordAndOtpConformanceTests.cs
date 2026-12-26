using System.Text;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class RfcPasswordAndOtpConformanceTests
{
   [Test]
   public async Task Argon2MatchesOfficialRfc9106Sections515253WithSecretAndAssociatedData()
   {
      var password = new byte[32];
      var salt = new byte[16];
      var secret = new byte[8];
      var associatedData = new byte[12];

      Array.Fill(password, (byte)0x01);
      Array.Fill(salt, (byte)0x02);
      Array.Fill(secret, (byte)0x03);
      Array.Fill(associatedData, (byte)0x04);

      var tagD = new byte[32];
      Argon2.DeriveKey(
         Argon2Type.Argon2d,
         password,
         salt,
         secret,
         associatedData,
         iterations: 3,
         memorySizeKiB: 32,
         parallelism: 4,
         tagD);
      await Assert.That(Convert.ToHexStringLower(tagD))
         .IsEqualTo("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb");

      var tagI = new byte[32];
      Argon2.DeriveKey(
         Argon2Type.Argon2i,
         password,
         salt,
         secret,
         associatedData,
         iterations: 3,
         memorySizeKiB: 32,
         parallelism: 4,
         tagI);
      await Assert.That(Convert.ToHexStringLower(tagI))
         .IsEqualTo("c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");

      var tagId = new byte[32];
      Argon2.DeriveKey(
         Argon2Type.Argon2id,
         password,
         salt,
         secret,
         associatedData,
         iterations: 3,
         memorySizeKiB: 32,
         parallelism: 4,
         tagId);
      await Assert.That(Convert.ToHexStringLower(tagId))
         .IsEqualTo("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

      var tagMinMem = new byte[4];
      Argon2.DeriveKey(
         Argon2Type.Argon2id,
         password,
         salt[..8],
         [],
         [],
         iterations: 1,
         memorySizeKiB: 8,
         parallelism: 1,
         tagMinMem);

      var tagMinMemRepeat = new byte[4];
      Argon2.DeriveKey(
         Argon2Type.Argon2id,
         password,
         salt[..8],
         [],
         [],
         iterations: 1,
         memorySizeKiB: 8,
         parallelism: 1,
         tagMinMemRepeat);

      await Assert.That(tagMinMem.SequenceEqual(tagMinMemRepeat)).IsTrue();
   }

   [Test]
   public async Task PhcHashCodecEnforcesPhcStringFormatGrammarAndRejectsMalformedInputs()
   {
      var salt = new byte[16];
      var hash = new byte[32];

      for (var i = 0; i < salt.Length; i++)
      {
         salt[i] = (byte)(0x10 + i);
      }

      for (var i = 0; i < hash.Length; i++)
      {
         hash[i] = (byte)(0x40 + i);
      }

      var formattedPlain = PhcHashCodec.FormatArgon2id(64, 2, 1, [], salt, hash);
      await Assert.That(formattedPlain.StartsWith("$argon2id$v=19$m=64,t=2,p=1$", StringComparison.Ordinal)).IsTrue();
      await Assert.That(formattedPlain.IndexOf('=', formattedPlain.LastIndexOf('$'))).IsEqualTo(-1);

      var saltOut = new byte[64];
      var hashOut = new byte[64];
      var okPlain = PhcHashCodec.TryParse(formattedPlain.AsSpan(), saltOut, out var sLen, hashOut, out var hLen, out var parsedPlain);
      await Assert.That(okPlain).IsTrue();
      await Assert.That(parsedPlain.Algorithm).IsEqualTo(PasswordHashAlgorithm.Argon2id);
      await Assert.That(parsedPlain.Version).IsEqualTo(19);
      await Assert.That(parsedPlain.MemorySizeKiB).IsEqualTo(64);
      await Assert.That(parsedPlain.Iterations).IsEqualTo(2);
      await Assert.That(parsedPlain.Parallelism).IsEqualTo(1);
      await Assert.That(parsedPlain.PepperKeyId).IsNull();
      await Assert.That(saltOut.AsSpan(0, sLen).SequenceEqual(salt)).IsTrue();
      await Assert.That(hashOut.AsSpan(0, hLen).SequenceEqual(hash)).IsTrue();

      var formattedKid = PhcHashCodec.FormatArgon2id(128, 3, 2, "pep:v1".AsSpan(), salt, hash);
      var okKid = PhcHashCodec.TryParse(formattedKid.AsSpan(), saltOut, out _, hashOut, out _, out var parsedKid);
      await Assert.That(okKid).IsTrue();
      await Assert.That(parsedKid.PepperKeyId).IsEqualTo("pep:v1");

      var b64Salt = Convert.ToBase64String(salt).TrimEnd('=');
      var b64Hash = Convert.ToBase64String(hash).TrimEnd('=');

      string[] malformed =
      [
         string.Empty,
         $"argon2id$v=19$m=64,t=2,p=1${b64Salt}${b64Hash}",
         $"$unknown$v=19$m=64,t=2,p=1${b64Salt}${b64Hash}",
         $"$argon2id$v=16$m=64,t=2,p=1${b64Salt}${b64Hash}",
         $"$argon2id$v=019$m=64,t=2,p=1${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=064,t=2,p=1${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1,${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1,m=64${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1,x=1${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1,kid=bad$id${b64Salt}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1${Convert.ToBase64String(salt)}${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1${b64Salt}${Convert.ToBase64String(hash)}",
         $"$argon2id$v=19$m=64,t=2,p=1${b64Salt}${b64Hash}$extra",
         $"$argon2id$v=19$m=64,t=2,p=1$AAAA${b64Hash}",
         $"$argon2id$v=19$m=64,t=2,p=1${b64Salt}$AAAAAAAAAAAAAAAA"
      ];

      for (var i = 0; i < malformed.Length; i++)
      {
         await Assert.That(PhcHashCodec.TryParse(malformed[i].AsSpan(), saltOut, out _, hashOut, out _, out _)).IsFalse();
      }
   }

   [Test]
   public async Task LegacyPbkdf2VerificationMatchesRfc8018AndRfc6070Sha256AndSha512Vectors()
   {
      const string password = "passwordPASSWORDpassword";
      var salt = Encoding.ASCII.GetBytes("saltSALTsaltSALTsaltSALTsaltSALTsalt");
      var dkSha256 = Convert.FromHexString("348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1");
      var dkSha512 = Convert.FromHexString(
         "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71" +
         "115b59f9e60cd9532fa33e0f75aefe30225c583a186cd82bd4daea9724a3d3b8");

      var phcSha256 = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha256, 4096, salt, dkSha256);
      var phcSha512 = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha512, 4096, salt, dkSha512);

      var disabledHasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with { AllowLegacyPbkdf2Verification = false });
      var disabledRes = disabledHasher.VerifyPassword(password.AsSpan(), phcSha256.AsSpan());
      await Assert.That(disabledRes.IsValid).IsFalse();
      await Assert.That(disabledRes.Error!.Value.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      var defaultFloorHasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with { AllowLegacyPbkdf2Verification = true });
      var floorRes = defaultFloorHasher.VerifyPassword(password.AsSpan(), phcSha256.AsSpan());
      await Assert.That(floorRes.IsValid).IsFalse();
      await Assert.That(floorRes.Error!.Value.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var migrationHasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with
         {
            AllowLegacyPbkdf2Verification = true,
            MinAllowedPbkdf2Iterations = 4096
         });

      var ok256 = migrationHasher.VerifyPassword(password.AsSpan(), phcSha256.AsSpan());
      await Assert.That(ok256.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);
      await Assert.That(ok256.Algorithm).IsEqualTo(PasswordHashAlgorithm.Pbkdf2Sha256);

      var ok512 = migrationHasher.VerifyPassword(password.AsSpan(), phcSha512.AsSpan());
      await Assert.That(ok512.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);
      await Assert.That(ok512.Algorithm).IsEqualTo(PasswordHashAlgorithm.Pbkdf2Sha512);

      var wrong256 = migrationHasher.VerifyPassword("wrongPASSWORDpassword".AsSpan(), phcSha256.AsSpan());
      await Assert.That(wrong256.IsValid).IsFalse();
   }

   [Test]
   public async Task HotpMatchesRfc4226AppendixDAllTenCountersAndSection72ResyncWindowBounds()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);
      var service = new TotpService(replay, timeProvider: clock);
      var secret = Encoding.ASCII.GetBytes("12345678901234567890");

      string[] expected =
      [
         "755224", "287082", "359152", "969429", "338314",
         "254676", "287922", "162583", "399871", "520489"
      ];

      var codeBuf = new char[6];

      for (var counter = 0L; counter < expected.Length; counter++)
      {
         var computed = service.TryComputeHotp(secret, counter, codeBuf, out var written);
         await Assert.That(computed).IsTrue();
         await Assert.That(written).IsEqualTo(6);
         await Assert.That(new string(codeBuf, 0, written)).IsEqualTo(expected[counter]);
      }

      var atWindowEdge = service.VerifyHotp(secret, expected[5].AsSpan(), expectedCounter: 0, lookAheadWindow: 5, subjectKey: "tok-a");
      await Assert.That(atWindowEdge.Failed).IsFalse();
      await Assert.That(atWindowEdge.Success).IsEqualTo(6L);

      var beyondWindowEdge = service.VerifyHotp(secret, expected[9].AsSpan(), expectedCounter: 6, lookAheadWindow: 2, subjectKey: "tok-b");
      await Assert.That(beyondWindowEdge.Failed).IsTrue();
      await Assert.That(beyondWindowEdge.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);

      var eightDigitBuf = new char[8];
      var eightOpts = new TotpOptions { Digits = 8 };
      await Assert.That(service.TryComputeHotp(secret, 0, eightDigitBuf, out var eightLen, eightOpts)).IsTrue();
      await Assert.That(eightLen).IsEqualTo(8);
      await Assert.That(new string(eightDigitBuf)).EndsWith(expected[0]);
   }

   [Test]
   public async Task TotpMatchesRfc6238AppendixBAllEighteenVectorsPreEpochFloorAndSection52ReplayRules()
   {
      var secretSha1 = Encoding.ASCII.GetBytes("12345678901234567890");
      var secretSha256 = Encoding.ASCII.GetBytes("12345678901234567890123456789012");
      var secretSha512 = Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234");

      (long UnixTime, string Sha1, string Sha256, string Sha512)[] vectors =
      [
         (59L, "94287082", "46119246", "90693936"),
         (1111111109L, "07081804", "68084774", "25091201"),
         (1111111111L, "14050471", "67062674", "99943326"),
         (1234567890L, "89005924", "91819424", "93441116"),
         (2000000000L, "69279037", "90698825", "38618901"),
         (20000000000L, "65353130", "77737706", "47863826")
      ];

      var totp = new TotpService();
      var buf = new char[8];
      var optsSha1 = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha1 };
      var optsSha256 = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha256 };
      var optsSha512 = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha512 };

      for (var i = 0; i < vectors.Length; i++)
      {
         var ts = DateTimeOffset.FromUnixTimeSeconds(vectors[i].UnixTime);

         await Assert.That(totp.TryComputeTotp(secretSha1, buf, out _, ts, optsSha1)).IsTrue();
         await Assert.That(new string(buf)).IsEqualTo(vectors[i].Sha1);

         await Assert.That(totp.TryComputeTotp(secretSha256, buf, out _, ts, optsSha256)).IsTrue();
         await Assert.That(new string(buf)).IsEqualTo(vectors[i].Sha256);

         await Assert.That(totp.TryComputeTotp(secretSha512, buf, out _, ts, optsSha512)).IsTrue();
         await Assert.That(new string(buf)).IsEqualTo(vectors[i].Sha512);
      }

      var preEpochA = new DateTimeOffset(1969, 12, 31, 23, 59, 59, TimeSpan.Zero);
      var epochZero = DateTimeOffset.UnixEpoch;
      var epochEndStep0 = DateTimeOffset.FromUnixTimeSeconds(29);
      var epochStep1 = DateTimeOffset.FromUnixTimeSeconds(30);
      var cPre = new char[6];
      var c0 = new char[6];
      var c29 = new char[6];
      var c30 = new char[6];

      await Assert.That(totp.TryComputeTotp(secretSha1, cPre, out _, timestampUtc: preEpochA)).IsFalse();
      await Assert.That(totp.TryComputeTotp(secretSha1, c0, out _, timestampUtc: epochZero)).IsTrue();
      await Assert.That(totp.TryComputeTotp(secretSha1, c29, out _, timestampUtc: epochEndStep0)).IsTrue();
      await Assert.That(totp.TryComputeTotp(secretSha1, c30, out _, timestampUtc: epochStep1)).IsTrue();
      await Assert.That(new string(c0)).IsEqualTo(new string(c29));
      await Assert.That(new string(c0)).IsNotEqualTo(new string(c30));

      var clock = new DeterministicTestClock(DateTimeOffset.FromUnixTimeSeconds(1_700_000_010));
      var replay = new InMemoryMfaReplayStore(clock);
      var strictService = new TotpService(
         replay,
         timeProvider: clock,
         defaultOptions: new TotpOptions { Digits = 6, PeriodSeconds = 30, AllowedBackwardSteps = 1, AllowedForwardSteps = 1 });

      var stepPrev = new char[6];
      var stepCurr = new char[6];
      var stepNext = new char[6];
      var stepTooFar = new char[6];

      await Assert.That(strictService.TryComputeTotp(secretSha1, stepPrev, out _, timestampUtc: clock.GetUtcNow().AddSeconds(-30))).IsTrue();
      await Assert.That(strictService.TryComputeTotp(secretSha1, stepCurr, out _, timestampUtc: clock.GetUtcNow())).IsTrue();
      await Assert.That(strictService.TryComputeTotp(secretSha1, stepNext, out _, timestampUtc: clock.GetUtcNow().AddSeconds(30))).IsTrue();
      await Assert.That(strictService.TryComputeTotp(secretSha1, stepTooFar, out _, timestampUtc: clock.GetUtcNow().AddSeconds(60))).IsTrue();

      var okPrev = strictService.VerifyTotp(secretSha1, stepPrev, subjectKey: "u-totp");
      await Assert.That(okPrev.Failed).IsFalse();
      await Assert.That(okPrev.Success.StepOffset).IsEqualTo(-1);

      var replayPrev = strictService.VerifyTotp(secretSha1, stepPrev, subjectKey: "u-totp");
      await Assert.That(replayPrev.Failed).IsTrue();
      await Assert.That(replayPrev.Error.Code).IsEqualTo(TokenErrorCode.ReplayDetected);

      var okNext = strictService.VerifyTotp(secretSha1, stepNext, subjectKey: "u-totp");
      await Assert.That(okNext.Failed).IsFalse();
      await Assert.That(okNext.Success.StepOffset).IsEqualTo(1);

      var failTooFar = strictService.VerifyTotp(secretSha1, stepTooFar, subjectKey: "u-totp");
      await Assert.That(failTooFar.Failed).IsTrue();
      await Assert.That(failTooFar.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
   }

   [Test]
   public async Task OtpAuthUriMatchesKeyUriSpecificationEncodingAndCanonicalSecretRules()
   {
      var uri = TotpService.BuildOtpAuthUri(
         "Beskar Auth & Co",
         "alice+ops@example.com",
         "mzxw6ytboi",
         new TotpOptions
         {
            Algorithm = TotpHashAlgorithm.Sha256,
            Digits = 8,
            PeriodSeconds = 60
         });

      await Assert.That(uri).IsEqualTo(
         "otpauth://totp/Beskar%20Auth%20%26%20Co:alice%2Bops%40example.com?secret=MZXW6YTBOI&issuer=Beskar%20Auth%20%26%20Co&algorithm=SHA256&digits=8&period=60");

      var uriSha512 = TotpService.BuildOtpAuthUri(
         "Beskar",
         "bob",
         "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
         new TotpOptions { Algorithm = TotpHashAlgorithm.Sha512, Digits = 6, PeriodSeconds = 15 });

      await Assert.That(uriSha512).IsEqualTo(
         "otpauth://totp/Beskar:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Beskar&algorithm=SHA512&digits=6&period=15");

      var uriPaddedNormalized = TotpService.BuildOtpAuthUri("Beskar", "carol", "mzxw6ytboi======");
      await Assert.That(uriPaddedNormalized).IsEqualTo(
         "otpauth://totp/Beskar:carol?secret=MZXW6YTBOI&issuer=Beskar&algorithm=SHA1&digits=6&period=30");

      (string Issuer, string Account, string Secret)[] invalidInputs =
      [
         ("Bad:Issuer", "alice", "MZXW6YTBOI"),
         ("Bad\nIssuer", "alice", "MZXW6YTBOI"),
         ("Beskar", "alice\r\nbob", "MZXW6YTBOI"),
         ("Beskar", "alice", "NOT_VALID_BASE32!"),
         ("Beskar", "alice", "MY==="),
         ("Beskar", "alice", "MZXW 6YTBOI")
      ];

      for (var i = 0; i < invalidInputs.Length; i++)
      {
         var threw = false;

         try
         {
            TotpService.BuildOtpAuthUri(invalidInputs[i].Issuer, invalidInputs[i].Account, invalidInputs[i].Secret);
         }
         catch (ArgumentException)
         {
            threw = true;
         }

         await Assert.That(threw).IsTrue();
      }
   }
}
