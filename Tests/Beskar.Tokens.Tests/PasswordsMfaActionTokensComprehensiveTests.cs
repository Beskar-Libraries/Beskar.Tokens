using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Tokens.ActionTokens;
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

public sealed class PasswordsMfaActionTokensComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments(64, 1, 1, "")]
   [Arguments(128, 2, 1, "pep-v1")]
   [Arguments(256, 3, 2, "key_2026.01-a")]
   public async Task PhcHashCodecFormatsAndParsesArgon2idRoundTrip(int memoryKiB, int iterations, int parallelism, string kid)
   {
      var salt = new byte[16];
      var hash = new byte[32];
      Array.Fill(salt, (byte)0x3A);
      Array.Fill(hash, (byte)0x7C);

      var formatted = PhcHashCodec.FormatArgon2id(memoryKiB, iterations, parallelism, kid.AsSpan(), salt, hash);
      var parsedSalt = new byte[32];
      var parsedHash = new byte[64];

      var ok = PhcHashCodec.TryParse(formatted.AsSpan(), parsedSalt, out var saltLen, parsedHash, out var hashLen, out var header);

      await Assert.That(ok).IsTrue();
      await Assert.That(header.Algorithm).IsEqualTo(PasswordHashAlgorithm.Argon2id);
      await Assert.That(header.Version).IsEqualTo(19);
      await Assert.That(header.MemorySizeKiB).IsEqualTo(memoryKiB);
      await Assert.That(header.Iterations).IsEqualTo(iterations);
      await Assert.That(header.Parallelism).IsEqualTo(parallelism);
      await Assert.That(header.PepperKeyId).IsEqualTo(string.IsNullOrEmpty(kid) ? null : kid);
      await Assert.That(saltLen).IsEqualTo(16);
      await Assert.That(hashLen).IsEqualTo(32);
      await Assert.That(parsedSalt[..saltLen].SequenceEqual(salt)).IsTrue();
      await Assert.That(parsedHash[..hashLen].SequenceEqual(hash)).IsTrue();
   }

   [Test]
   [Arguments(PasswordHashAlgorithm.Pbkdf2Sha256, 10_000)]
   [Arguments(PasswordHashAlgorithm.Pbkdf2Sha512, 50_000)]
   public async Task PhcHashCodecFormatsAndParsesPbkdf2RoundTrip(PasswordHashAlgorithm alg, int iterations)
   {
      var salt = new byte[16];
      var hash = new byte[32];
      Array.Fill(salt, (byte)0x12);
      Array.Fill(hash, (byte)0x9E);

      var formatted = PhcHashCodec.FormatPbkdf2(alg, iterations, salt, hash);
      var parsedSalt = new byte[32];
      var parsedHash = new byte[64];

      var ok = PhcHashCodec.TryParse(formatted.AsSpan(), parsedSalt, out var saltLen, parsedHash, out var hashLen, out var header);

      await Assert.That(ok).IsTrue();
      await Assert.That(header.Algorithm).IsEqualTo(alg);
      await Assert.That(header.Iterations).IsEqualTo(iterations);
      await Assert.That(saltLen).IsEqualTo(16);
      await Assert.That(hashLen).IsEqualTo(32);
   }

   [Test]
   [Arguments("")]
   [Arguments("argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$scrypt$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=18$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=019$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=064,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=01,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=01$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=1,$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=1,x=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=1,kid=bad$id$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
   [Arguments("$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$extra")]
   [Arguments("$pbkdf2-sha256$i=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$pbkdf2-sha256$i=010000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("$pbkdf2-sha256$x=10000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
   public async Task PhcHashCodecRejectsMalformedNonCanonicalAndInvalidStrings(string malformed)
   {
      var salt = new byte[64];
      var hash = new byte[64];

      var ok = PhcHashCodec.TryParse(malformed.AsSpan(), salt, out _, hash, out _, out _);
      await Assert.That(ok).IsFalse();
   }

   [Test]
   [Arguments("CorrectHorseBatteryStaple!")]
   [Arguments("a")]
   [Arguments("p@ssw0rd\twith spaces")]
   [Arguments("caf\u00E9-nfc")]
   [Arguments("パスワード🔐2026")]
   public async Task Argon2idPasswordHasherHashesVerifiesAndRejectsWrongPasswords(string password)
   {
      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep-v1");
      var hasher = new Argon2idPasswordHasher(pepper, PasswordHasherOptions.Testing);
      var aad = Encoding.UTF8.GetBytes("user:123|tenant:acme");

      var hashed = hasher.HashPassword(password.AsSpan(), aad);
      await Assert.That(hashed.Failed).IsFalse();

      var ok = hasher.VerifyPassword(password.AsSpan(), hashed.Success!.AsSpan(), aad);
      await Assert.That(ok.IsValid).IsTrue();
      await Assert.That(ok.Status).IsEqualTo(PasswordVerificationStatus.Success);

      var wrongPw = hasher.VerifyPassword($"{password}x".AsSpan(), hashed.Success.AsSpan(), aad);
      await Assert.That(wrongPw.IsValid).IsFalse();
      await Assert.That(wrongPw.Status).IsEqualTo(PasswordVerificationStatus.Failed);

      var wrongAad = hasher.VerifyPassword(password.AsSpan(), hashed.Success.AsSpan(), Encoding.UTF8.GetBytes("user:999"));
      await Assert.That(wrongAad.IsValid).IsFalse();
      await Assert.That(wrongAad.Status).IsEqualTo(PasswordVerificationStatus.Failed);
   }

   [Test]
   public async Task Argon2idPasswordHasherNormalizesUnicodeNfcAndSignalsRehashOnUpgradeOrPepperRotation()
   {
      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep-v1");
      var opts = PasswordHasherOptions.Testing with { NormalizeUnicode = true };
      var hasher = new Argon2idPasswordHasher(pepper, opts);

      var composed = "caf\u00E9";
      var decomposed = "cafe\u0301";

      var hash = hasher.HashPassword(composed.AsSpan()).Success!;
      var verifiedDecomposed = hasher.VerifyPassword(decomposed.AsSpan(), hash.AsSpan());
      await Assert.That(verifiedDecomposed.Status).IsEqualTo(PasswordVerificationStatus.Success);

      pepper.Rotate("pep-v2");
      var needsRehashPepper = hasher.VerifyPassword(composed.AsSpan(), hash.AsSpan());
      await Assert.That(needsRehashPepper.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);

      var strongerHasher = new Argon2idPasswordHasher(
         pepper,
         PasswordHasherOptions.Testing with { MemorySizeKiB = 128, Iterations = 2 });
      var needsRehashCost = strongerHasher.VerifyPassword(composed.AsSpan(), hash.AsSpan());
      await Assert.That(needsRehashCost.Status).IsEqualTo(PasswordVerificationStatus.SuccessRehashNeeded);

      strongerHasher.VerifyDummy(composed.AsSpan());
   }

   [Test]
   [Arguments(PasswordHashAlgorithm.Pbkdf2Sha256, 10_000, true, PasswordVerificationStatus.SuccessRehashNeeded)]
   [Arguments(PasswordHashAlgorithm.Pbkdf2Sha512, 10_000, true, PasswordVerificationStatus.SuccessRehashNeeded)]
   [Arguments(PasswordHashAlgorithm.Pbkdf2Sha256, 10_000, false, PasswordVerificationStatus.Failed)]
   [Arguments(PasswordHashAlgorithm.Pbkdf2Sha256, 5_000, true, PasswordVerificationStatus.Failed)]
   public async Task Argon2idPasswordHasherLegacyPbkdf2PolicyMatrixWorks(
      PasswordHashAlgorithm alg,
      int iterations,
      bool allowLegacy,
      PasswordVerificationStatus expectedStatus)
   {
      var salt = new byte[16];
      Array.Fill(salt, (byte)0x44);
      var hashAlg = alg == PasswordHashAlgorithm.Pbkdf2Sha512 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
      var derived = Rfc2898DeriveBytes.Pbkdf2("legacy-pass"u8, salt, iterations, hashAlg, 32);
      var phc = PhcHashCodec.FormatPbkdf2(alg, iterations, salt, derived);

      var hasher = new Argon2idPasswordHasher(
         pepperProvider: null,
         options: PasswordHasherOptions.Testing with
         {
            UsePepper = false,
            AllowLegacyPbkdf2Verification = allowLegacy,
            MinAllowedPbkdf2Iterations = 10_000
         });

      var res = hasher.VerifyPassword("legacy-pass".AsSpan(), phc.AsSpan());
      await Assert.That(res.Status).IsEqualTo(expectedStatus);
   }

   [Test]
   [Arguments(0, 2, 1)]
   [Arguments(64, 0, 1)]
   [Arguments(64, 2, 0)]
   [Arguments(64, 2, 9)]
   [Arguments(4, 2, 1)]
   public async Task Argon2idPasswordHasherRejectsInvalidCostOptions(int memKiB, int iterations, int parallelism)
   {
      var threw = false;

      try
      {
         _ = new Argon2idPasswordHasher(
            pepperProvider: null,
            options: PasswordHasherOptions.Testing with
            {
               MemorySizeKiB = memKiB,
               Iterations = iterations,
               DegreeOfParallelism = parallelism
            });
      }
      catch (ArgumentOutOfRangeException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(TotpHashAlgorithm.Sha1, 6, 30, 59L, "287082")]
   [Arguments(TotpHashAlgorithm.Sha1, 8, 30, 59L, "94287082")]
   [Arguments(TotpHashAlgorithm.Sha1, 8, 30, 1111111109L, "07081804")]
   [Arguments(TotpHashAlgorithm.Sha1, 8, 30, 1111111111L, "14050471")]
   [Arguments(TotpHashAlgorithm.Sha1, 8, 30, 1234567890L, "89005924")]
   [Arguments(TotpHashAlgorithm.Sha1, 8, 30, 2000000000L, "69279037")]
   [Arguments(TotpHashAlgorithm.Sha256, 8, 30, 59L, "46119246")]
   [Arguments(TotpHashAlgorithm.Sha256, 8, 30, 1111111109L, "68084774")]
   [Arguments(TotpHashAlgorithm.Sha256, 8, 30, 1234567890L, "91819424")]
   [Arguments(TotpHashAlgorithm.Sha512, 8, 30, 59L, "90693936")]
   [Arguments(TotpHashAlgorithm.Sha512, 8, 30, 1111111109L, "25091201")]
   [Arguments(TotpHashAlgorithm.Sha512, 8, 30, 1234567890L, "93441116")]
   public async Task TotpServiceMatchesRfc6238OfficialTestVectors(
      TotpHashAlgorithm alg,
      int digits,
      int period,
      long unixSeconds,
      string expectedCode)
   {
      var secretAscii = alg switch
      {
         TotpHashAlgorithm.Sha1 => "12345678901234567890",
         TotpHashAlgorithm.Sha256 => "12345678901234567890123456789012",
         TotpHashAlgorithm.Sha512 => "1234567890123456789012345678901234567890123456789012345678901234",
         _ => throw new ArgumentOutOfRangeException(nameof(alg))
      };

      var secret = Encoding.ASCII.GetBytes(secretAscii);
      var atTime = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
      var clock = new DeterministicTestClock(atTime);
      var opts = new TotpOptions { Algorithm = alg, Digits = digits, PeriodSeconds = period };
      var totp = new TotpService(timeProvider: clock, defaultOptions: opts);

      var codeChars = new char[digits];
      var computedOk = totp.TryComputeTotp(secret, codeChars, out var written, atTime, opts);
      var computed = new string(codeChars, 0, written);

      await Assert.That(computedOk).IsTrue();
      await Assert.That(computed).IsEqualTo(expectedCode);

      var verified = totp.VerifyTotp(secret, expectedCode.AsSpan(), "rfc-user", opts);
      await Assert.That(verified.Failed).IsFalse();
      await Assert.That(verified.Success.StepOffset).IsEqualTo(0);
   }

   [Test]
   [Arguments(0L, "755224")]
   [Arguments(1L, "287082")]
   [Arguments(2L, "359152")]
   [Arguments(3L, "969429")]
   [Arguments(4L, "338314")]
   [Arguments(5L, "254676")]
   [Arguments(6L, "287922")]
   [Arguments(7L, "162583")]
   [Arguments(8L, "399871")]
   [Arguments(9L, "520489")]
   public async Task TotpServiceMatchesRfc4226HotpOfficialTestVectors(long counter, string expectedCode)
   {
      var secret = Encoding.ASCII.GetBytes("12345678901234567890");
      var totp = new TotpService(timeProvider: new DeterministicTestClock(BaseTime));

      var codeChars = new char[6];
      var computedOk = totp.TryComputeHotp(secret, counter, codeChars, out var written);
      var computed = new string(codeChars, 0, written);

      await Assert.That(computedOk).IsTrue();
      await Assert.That(computed).IsEqualTo(expectedCode);

      var verified = totp.VerifyHotp(secret, expectedCode.AsSpan(), counter, lookAheadWindow: 0);
      await Assert.That(verified.Failed).IsFalse();
      await Assert.That(verified.Success).IsEqualTo(counter + 1);
   }

   [Test]
   [Arguments(-1, true)]
   [Arguments(0, true)]
   [Arguments(1, true)]
   [Arguments(-2, false)]
   [Arguments(2, false)]
   public async Task TotpServiceEnforcesDriftWindowAndBase32Separators(int stepOffset, bool shouldSucceed)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var replay = new InMemoryMfaReplayStore(clock);
      var totp = new TotpService(replay, timeProvider: clock);
      var enrolled = totp.CreateEnrollment("Beskar Auth", "alice@acme.test").Success!;

      var secretBytes = new byte[64];
      Base32Codec.TryDecode(enrolled.SecretBase32.AsSpan(), secretBytes, out var secretLen);
      var codeChars = new char[6];
      totp.TryComputeTotp(secretBytes.AsSpan(0, secretLen), codeChars, out var written, BaseTime.AddSeconds(stepOffset * 30));
      var codeAtOffset = new string(codeChars, 0, written);

      var separatedBase32 = $"{enrolled.SecretBase32[..4]}-{enrolled.SecretBase32[4..]}".ToLowerInvariant();
      var res = totp.VerifyTotpBase32(separatedBase32.AsSpan(), codeAtOffset.AsSpan(), "user:drift");

      await Assert.That(res.Failed).IsEqualTo(!shouldSucceed);

      if (shouldSucceed)
      {
         await Assert.That(res.Success.StepOffset).IsEqualTo(stepOffset);
         var replayed = totp.VerifyTotpBase32(enrolled.SecretBase32.AsSpan(), codeAtOffset.AsSpan(), "user:drift");
         await Assert.That(replayed.Error.Code).IsEqualTo(TokenErrorCode.ReplayDetected);
      }
   }

   [Test]
   [Arguments(5, 30, 1)]
   [Arguments(7, 30, 1)]
   [Arguments(6, 0, 1)]
   [Arguments(6, 30, -1)]
   public async Task TotpServiceRejectsInvalidDefaultOptions(int digits, int periodSeconds, int backwardSteps)
   {
      var threw = false;

      try
      {
         _ = new TotpService(defaultOptions: new TotpOptions
         {
            Digits = digits,
            PeriodSeconds = periodSeconds,
            AllowedBackwardSteps = backwardSteps
         });
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(ActionTokenPurpose.MagicLinkLogin, null, true)]
   [Arguments(ActionTokenPurpose.MagicLinkLogin, null, false)]
   [Arguments(ActionTokenPurpose.EmailVerification, null, true)]
   [Arguments(ActionTokenPurpose.PasswordReset, null, true)]
   [Arguments(ActionTokenPurpose.MfaChallenge, null, true)]
   [Arguments(ActionTokenPurpose.InviteAccept, null, true)]
   [Arguments(ActionTokenPurpose.DeviceApproval, null, true)]
   [Arguments(ActionTokenPurpose.StepUpVerification, null, true)]
   [Arguments(ActionTokenPurpose.ApiKeyConfirmation, null, true)]
   [Arguments(ActionTokenPurpose.EmailChange, null, true)]
   [Arguments(ActionTokenPurpose.Custom, "billing-transfer", true)]
   [Arguments(ActionTokenPurpose.Custom, "billing-transfer", false)]
   public async Task ActionTokenServiceRoundTripsAllPurposesInEncryptedAndSignedModes(
      ActionTokenPurpose purpose,
      string? customPurpose,
      bool encryptPayload)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act", clock);
      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock);
      var revocations = new InMemoryTokenRevocationProvider(clock);
      var service = new ActionTokenService(sym, consumption, revocations, timeProvider: clock);

      var issued = service.Issue(new ActionTokenRequest
      {
         Purpose = purpose,
         CustomPurpose = customPurpose,
         SubjectId = "user:act",
         TenantId = "acme",
         Target = "alice@acme.test",
         Lifetime = TimeSpan.FromMinutes(15),
         EncryptPayload = encryptPayload,
         BindingContext = "ctx:session-42",
         Metadata = [new TokenClaim("origin", "web", TokenClaimValueKind.String)]
      });

      await Assert.That(issued.Failed).IsFalse();

      var verifyReq = new ActionTokenVerificationRequest
      {
         ExpectedPurpose = purpose,
         ExpectedCustomPurpose = customPurpose,
         ExpectedSubjectId = "user:act",
         ExpectedTenantId = "acme",
         ExpectedTarget = "alice@acme.test",
         BindingContext = "ctx:session-42",
         RequireEncrypted = encryptPayload,
         Consume = true
      };

      var validated = service.Validate(issued.Success!.Token.AsSpan(), verifyReq);
      await Assert.That(validated.Failed).IsFalse();
      await Assert.That(validated.Success!.Purpose).IsEqualTo(purpose);
      await Assert.That(validated.Success.SubjectId).IsEqualTo("user:act");
      await Assert.That(validated.Success.TenantId).IsEqualTo("acme");
      await Assert.That(validated.Success.Target).IsEqualTo("alice@acme.test");

      var secondUse = service.Validate(issued.Success.Token.AsSpan(), verifyReq);
      await Assert.That(secondUse.Error.Code).IsEqualTo(TokenErrorCode.AlreadyConsumed);
   }

   [Test]
   [Arguments(ActionTokenPurpose.EmailVerification, "user:act", "acme", "alice@acme.test", "ctx-1", TokenErrorCode.PurposeMismatch)]
   [Arguments(ActionTokenPurpose.PasswordReset, "user:other", "acme", "alice@acme.test", "ctx-1", TokenErrorCode.SubjectMismatch)]
   [Arguments(ActionTokenPurpose.PasswordReset, "user:act", "other", "alice@acme.test", "ctx-1", TokenErrorCode.BindingMismatch)]
   [Arguments(ActionTokenPurpose.PasswordReset, "user:act", "acme", "bob@acme.test", "ctx-1", TokenErrorCode.BindingMismatch)]
   [Arguments(ActionTokenPurpose.PasswordReset, "user:act", "acme", "alice@acme.test", "ctx-wrong", TokenErrorCode.BindingMismatch)]
   public async Task ActionTokenServiceEnforcesAllMismatchErrorsWithoutConsuming(
      ActionTokenPurpose expectedPurpose,
      string expectedSubject,
      string expectedTenant,
      string expectedTarget,
      string bindingContext,
      TokenErrorCode expectedCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act", clock);
      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock);
      var service = new ActionTokenService(sym, consumption, timeProvider: clock);

      var issued = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.PasswordReset,
         SubjectId = "user:act",
         TenantId = "acme",
         Target = "alice@acme.test",
         BindingContext = "ctx-1",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var mismatch = service.Validate(issued.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = expectedPurpose,
         ExpectedSubjectId = expectedSubject,
         ExpectedTenantId = expectedTenant,
         ExpectedTarget = expectedTarget,
         BindingContext = bindingContext,
         Consume = true
      });

      await Assert.That(mismatch.Failed).IsTrue();
      await Assert.That(mismatch.Error.Code).IsEqualTo(expectedCode);

      var validAfterFailedCheck = service.Validate(issued.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         ExpectedSubjectId = "user:act",
         ExpectedTenantId = "acme",
         ExpectedTarget = "alice@acme.test",
         BindingContext = "ctx-1",
         Consume = true
      });
      await Assert.That(validAfterFailedCheck.Failed).IsFalse();
   }

   [Test]
   public async Task ActionTokenServiceMultiUseRevocationAndExpiryBoundariesWork()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act", clock);
      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock);
      var revocations = new InMemoryTokenRevocationProvider(clock);
      var service = new ActionTokenService(sym, consumption, revocations, timeProvider: clock);

      var multi = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.InviteAccept,
         SubjectId = "org:acme",
         SingleUse = false,
         MaxUses = 3,
         Lifetime = TimeSpan.FromMinutes(20)
      }).Success!;

      var verify = new ActionTokenVerificationRequest { ExpectedPurpose = ActionTokenPurpose.InviteAccept, Consume = true };

      await Assert.That(service.Validate(multi.Token.AsSpan(), verify).Failed).IsFalse();
      await Assert.That(service.Validate(multi.Token.AsSpan(), verify).Failed).IsFalse();
      await Assert.That(service.Validate(multi.Token.AsSpan(), verify).Failed).IsFalse();
      await Assert.That(service.Validate(multi.Token.AsSpan(), verify).Error.Code).IsEqualTo(TokenErrorCode.AlreadyConsumed);

      var revocable = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "u2",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      service.Revoke(revocable.Payload.TokenId, revocable.Payload.ExpiresAtUtc);
      var revRes = service.Validate(revocable.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         Consume = true
      });
      await Assert.That(revRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);

      var expiring = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "u3",
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      clock.Advance(TimeSpan.FromMinutes(5));
      var expRes = service.Validate(expiring.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         Consume = true
      });
      await Assert.That(expRes.Error.Code).IsEqualTo(TokenErrorCode.Expired);
   }

   [Test]
   [Arguments("pep_v1", true)]
   [Arguments("pep-2026.01", true)]
   [Arguments("pep:v1", true)]
   [Arguments("A_Z.0-9", true)]
   [Arguments("", false)]
   [Arguments("   ", false)]
   [Arguments("bad/id", false)]
   [Arguments("bad$id", false)]
   [Arguments("bad,id", false)]
   [Arguments("bad=id", false)]
   [Arguments("bad id", false)]
   public async Task InMemoryPasswordPepperProviderValidatesPhcKeyIdentifiers(string keyId, bool expectedValid)
   {
      await Assert.That(InMemoryPasswordPepperProvider.IsValidPhcKeyId(keyId.AsSpan())).IsEqualTo(expectedValid);
   }

   [Test]
   [Arguments(0)]
   [Arguments(15)]
   [Arguments(65)]
   public async Task InMemoryPasswordPepperProviderRejectsInvalidKeySizesAndSupportsCloneRevokeDispose(int invalidSize)
   {
      var threw = false;

      try
      {
         using var _ = InMemoryPasswordPepperProvider.CreateRandom(invalidSize, "pep_v1");
      }
      catch (ArgumentOutOfRangeException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();

      using var provider = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      provider.Rotate("pep_v2");

      using var clone = provider.Clone();
      var buf = new byte[32];

      await Assert.That(clone.TryExportActivePepper(buf, out var activeId, out var written).Failed).IsFalse();
      await Assert.That(activeId).IsEqualTo("pep_v2");
      await Assert.That(written).IsEqualTo(32);
      await Assert.That(clone.TryExportPepper("pep_v1".AsSpan(), buf, out _).Failed).IsFalse();
      await Assert.That(clone.TryExportPepper("missing".AsSpan(), buf, out _).Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      clone.RevokeKey("pep_v1");
      await Assert.That(clone.TryExportPepper("pep_v1".AsSpan(), buf, out _).Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);

      clone.Dispose();
      await Assert.That(clone.TryExportActivePepper(buf, out _, out _).Error.Code).IsEqualTo(TokenErrorCode.Disposed);
      await Assert.That(provider.TryExportActivePepper(buf, out _, out _).Failed).IsFalse();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(4)]
   public async Task RecoveryCodesNormalizeFormattingRejectWrongCodesAndSupportSingleUseTracking(int matchIndex)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "rec", clock);
      var replay = new InMemoryMfaReplayStore(clock);
      var totp = new TotpService(replay, pepper, timeProvider: clock);

      var batch = totp.GenerateRecoveryCodes(count: 5, segmentCount: 3, segmentLength: 4).Success!;
      var raw = batch.PlaintextCodes[matchIndex].ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal);

      var verified = totp.VerifyRecoveryCode(raw.AsSpan(), batch.HashedCodes, "user:rec");
      await Assert.That(verified.Failed).IsFalse();
      await Assert.That(verified.Success).IsEqualTo(matchIndex);

      var wrong = totp.VerifyRecoveryCode("XXXX-YYYY-ZZZZ".AsSpan(), batch.HashedCodes, "user:rec");
      await Assert.That(wrong.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
   }
}
