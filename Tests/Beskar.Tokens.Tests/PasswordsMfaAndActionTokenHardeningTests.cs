using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class PasswordsMfaAndActionTokenHardeningTests
{
   [Test]
   public async Task LegacyPbkdf2IsDisabledByDefaultAndRespectsPepperPolicyAssociatedDataAndIterationFloor()
   {
      var salt = new byte[16];
      RandomNumberGenerator.Fill(salt);
      var lowIterHash = new byte[32];
      var normalHash = new byte[32];
      Rfc2898DeriveBytes.Pbkdf2("Secret!123"u8, salt, lowIterHash, 1, HashAlgorithmName.SHA256);
      Rfc2898DeriveBytes.Pbkdf2("Secret!123"u8, salt, normalHash, 10_000, HashAlgorithmName.SHA256);

      var lowIterPhc = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha256, 1, salt, lowIterHash);
      var normalPhc = PhcHashCodec.FormatPbkdf2(PasswordHashAlgorithm.Pbkdf2Sha256, 10_000, salt, normalHash);

      var defaultHasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var defaultRes = defaultHasher.VerifyPassword("Secret!123".AsSpan(), normalPhc.AsSpan());
      await Assert.That(defaultRes.IsValid).IsFalse();
      await Assert.That(defaultRes.Error?.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      var strictPepperHasher = new Argon2idPasswordHasher(
         pepper,
         PasswordHasherOptions.Testing with
         {
            AllowLegacyPbkdf2Verification = true,
            AllowUnpepperedVerification = false
         });
      var strictPepperRes = strictPepperHasher.VerifyPassword("Secret!123".AsSpan(), normalPhc.AsSpan());
      await Assert.That(strictPepperRes.IsValid).IsFalse();

      var migrationHasher = new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with { AllowLegacyPbkdf2Verification = true });

      var withAadRes = migrationHasher.VerifyPassword("Secret!123".AsSpan(), normalPhc.AsSpan(), "user:42"u8);
      await Assert.That(withAadRes.IsValid).IsFalse();

      var lowIterRes = migrationHasher.VerifyPassword("Secret!123".AsSpan(), lowIterPhc.AsSpan());
      await Assert.That(lowIterRes.IsValid).IsFalse();
   }

   [Test]
   public async Task Argon2idPasswordHasherRejectsUnpairedSurrogatesLeadingZeroPhcAndExcessiveCostOptions()
   {
      var hasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var validHash = hasher.HashPassword("GoodPass!1".AsSpan()).Success!;
      var unpairedSurrogate = "pass\uD800word";

      var hashRes = hasher.HashPassword(unpairedSurrogate.AsSpan());
      await Assert.That(hashRes.Failed).IsTrue();
      await Assert.That(hashRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var verifyRes = hasher.VerifyPassword(unpairedSurrogate.AsSpan(), validHash.AsSpan());
      await Assert.That(verifyRes.IsValid).IsFalse();
      await Assert.That(verifyRes.Error?.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      hasher.VerifyDummy(unpairedSurrogate.AsSpan());

      var leadingZeroPhc = validHash.Replace("$v=19$m=64,t=2,p=1$", "$v=019$m=0064,t=02,p=01$", StringComparison.Ordinal);
      var leadingZeroRes = hasher.VerifyPassword("GoodPass!1".AsSpan(), leadingZeroPhc.AsSpan());
      await Assert.That(leadingZeroRes.IsValid).IsFalse();

      await Assert.That(() => new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with { MaxAllowedMemorySizeKiB = int.MaxValue }))
         .Throws<ArgumentOutOfRangeException>();

      await Assert.That(() => new Argon2idPasswordHasher(
         options: PasswordHasherOptions.Testing with { MaxAllowedParallelism = 500_000_000 }))
         .Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task BoundedReplayAndConsumptionStoresFailClosedImmediatelyOnTriggeringActiveEviction()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var exp = clock.GetUtcNow().AddMinutes(10);

      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock, maxEntries: 64, failClosedOnActiveEviction: true);

      for (var i = 0; i < 64; i++)
      {
         await Assert.That(consumption.TryConsume($"tok-{i.ToString(CultureInfo.InvariantCulture)}", maxUses: 1, exp)).IsTrue();
      }

      var triggeringConsume = consumption.TryConsume("tok-64", maxUses: 1, exp);
      await Assert.That(triggeringConsume).IsFalse();

      var replay = new InMemoryMfaReplayStore(clock, maxSubjects: 64, failClosedOnActiveEviction: true);

      for (var i = 0; i < 64; i++)
      {
         await Assert.That(replay.TryConsumeTimeStep($"sub-{i.ToString(CultureInfo.InvariantCulture)}", 1000, exp)).IsTrue();
      }

      var triggeringStep = replay.TryConsumeTimeStep("sub-64", 1000, exp);
      await Assert.That(triggeringStep).IsFalse();
   }

   [Test]
   public async Task TotpRecoveryVerificationPreservesPepperAfterFailedKeyExportAndHandlesNullProviderAndEntries()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "rec", clock);
      var totp = new TotpService(replay, pepper, timeProvider: clock);

      var batchV1 = totp.GenerateRecoveryCodes(count: 2).Success!;
      var v2KeyId = pepper.RotateRandom(32, "rec");
      var batchV2 = totp.GenerateRecoveryCodes(count: 1).Success!;
      pepper.RevokeKey(v2KeyId);

      HashedRecoveryCode[] mixed =
      [
         batchV1.HashedCodes[0],
         batchV2.HashedCodes[0],
         batchV1.HashedCodes[1]
      ];

      var matchAfterRevoked = totp.VerifyRecoveryCode(batchV1.PlaintextCodes[1].AsSpan(), mixed, "user-mixed");
      await Assert.That(matchAfterRevoked.Failed).IsFalse();
      await Assert.That(matchAfterRevoked.Success).IsEqualTo(2);

      HashedRecoveryCode[] withNull = [null!, batchV1.HashedCodes[0]];
      var matchWithNull = totp.VerifyRecoveryCode(batchV1.PlaintextCodes[0].AsSpan(), withNull, "user-null");
      await Assert.That(matchWithNull.Failed).IsFalse();
      await Assert.That(matchWithNull.Success).IsEqualTo(1);

      var noPepperReplay = new InMemoryMfaReplayStore(clock);
      var noPepperTotp = new TotpService(
         noPepperReplay,
         recoveryPepperProvider: null,
         timeProvider: clock,
         defaultOptions: new TotpOptions { MaxFailedAttempts = 1, LockoutDuration = TimeSpan.FromMinutes(10) });

      var missingProviderRes = noPepperTotp.VerifyRecoveryCode(batchV1.PlaintextCodes[0].AsSpan(), batchV1.HashedCodes, "user-nopep");
      await Assert.That(missingProviderRes.Failed).IsTrue();
      await Assert.That(missingProviderRes.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);
      await Assert.That(noPepperReplay.IsLockedOut("user-nopep", clock.GetUtcNow(), out _)).IsFalse();
   }

   [Test]
   public async Task TotpServiceValidatesDefaultOptionsZeroDurationLockoutCanonicalUriAndSeparatedBase32Secret()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));

      await Assert.That(() => new TotpService(defaultOptions: new TotpOptions { Digits = 7 }))
         .Throws<ArgumentException>();

      var replay = new InMemoryMfaReplayStore(clock);
      var lockedZero = replay.RecordFailure("user-zero", maxFailedAttempts: 1, lockoutDuration: TimeSpan.Zero, clock.GetUtcNow());
      await Assert.That(lockedZero).IsFalse();
      await Assert.That(replay.IsLockedOut("user-zero", clock.GetUtcNow(), out _)).IsFalse();

      var canonicalUpper = Base32Codec.Encode("hello-world"u8);
      var paddedLower = canonicalUpper.ToLowerInvariant() + "======";
      var uri = TotpService.BuildOtpAuthUri("Beskar", "alice", paddedLower);
      await Assert.That(uri.Contains($"secret={canonicalUpper}&", StringComparison.Ordinal)).IsTrue();
      await Assert.That(uri.Contains("%3D", StringComparison.Ordinal)).IsFalse();

      var raw128 = new byte[128];
      RandomNumberGenerator.Fill(raw128);
      var encoded128 = Base32Codec.Encode(raw128);
      var sb = new StringBuilder(encoded128.Length + 64);

      for (var i = 0; i < encoded128.Length; i++)
      {
         if (i > 0 && (i & 3) == 0)
         {
            sb.Append(' ');
         }

         sb.Append(encoded128[i]);
      }

      var totp = new TotpService(replay, timeProvider: clock);
      var codeBuf = new char[6];
      await Assert.That(totp.TryComputeTotp(raw128, codeBuf, out _)).IsTrue();

      var verifySeparated = totp.VerifyTotpBase32(sb.ToString().AsSpan(), codeBuf, "user-128");
      await Assert.That(verifySeparated.Failed).IsFalse();
   }

   [Test]
   public async Task ActionTokenServiceFailsLoudlyOnRevokeWithoutProviderAndSaltsPlaintextBindingDigest()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act", clock);
      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock);
      var audit = new CapturingTokenAuditSink();
      var serviceNoRevocation = new ActionTokenService(sym, consumption, revocationProvider: null, auditSink: audit, timeProvider: clock);

      await Assert.That(() => serviceNoRevocation.Revoke("tok-1", clock.GetUtcNow().AddMinutes(5)))
         .Throws<InvalidOperationException>();
      await Assert.That(audit.Snapshot().Any(static e => e.Action == TokenAuditAction.TokenRevoked && e.Succeeded)).IsFalse();

      var tok1 = serviceNoRevocation.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "u1",
         Lifetime = TimeSpan.FromMinutes(10),
         EncryptPayload = false,
         BindingContext = "session-shared"
      }).Success!;

      var tok2 = serviceNoRevocation.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "u1",
         Lifetime = TimeSpan.FromMinutes(10),
         EncryptPayload = false,
         BindingContext = "session-shared"
      }).Success!;

      var payload1Bytes = Base64Url.DecodeFromChars(tok1.Token.Split('.')[3]);
      var payload2Bytes = Base64Url.DecodeFromChars(tok2.Token.Split('.')[3]);
      using var doc1 = JsonDocument.Parse(payload1Bytes);
      using var doc2 = JsonDocument.Parse(payload2Bytes);
      var bnd1 = doc1.RootElement.GetProperty("bnd").GetString();
      var bnd2 = doc2.RootElement.GetProperty("bnd").GetString();

      await Assert.That(bnd1).IsNotEqualTo(bnd2);

      var val1 = serviceNoRevocation.Validate(tok1.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification,
         BindingContext = "session-shared"
      });
      await Assert.That(val1.Failed).IsFalse();

      var wrongBind = serviceNoRevocation.Validate(tok2.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification,
         BindingContext = "session-other"
      });
      await Assert.That(wrongBind.Failed).IsTrue();
      await Assert.That(wrongBind.Error.Code).IsEqualTo(TokenErrorCode.BindingMismatch);
   }

   [Test]
   public async Task AddBeskarTokensTemplateCloneHonorsRegisteredTimeProvider()
   {
      var templateClock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var diClock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 10, 0, TimeSpan.Zero));

      using var template = new InMemorySymmetricTokenKeyProvider(
         "exp-v1",
         RandomNumberGenerator.GetBytes(32),
         templateClock,
         expiresAtUtc: templateClock.GetUtcNow().AddMinutes(5));

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(diClock);
      services.AddBeskarTokens(template);

      await using var provider = services.BuildServiceProvider();
      var sym = provider.GetRequiredService<ISymmetricTokenKeyProvider>();
      var buf = new byte[32];
      var exportRes = sym.TryExportKey("exp-v1".AsSpan(), buf, out _);

      await Assert.That(exportRes.Failed).IsTrue();
      await Assert.That(exportRes.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
   }

   [Test]
   public async Task MfaReplayStoreTryResetFailuresIfNotLockedOutFailsClosedWhenLockedOrEvicted()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock, maxSubjects: 64, failClosedOnActiveEviction: true);
      var now = clock.GetUtcNow();

      await Assert.That(replay.TryResetFailuresIfNotLockedOut("alice", now)).IsTrue();
      await Assert.That(replay.RecordFailure("alice", maxFailedAttempts: 2, lockoutDuration: TimeSpan.FromMinutes(10), now)).IsFalse();
      await Assert.That(replay.TryResetFailuresIfNotLockedOut("alice", now)).IsTrue();

      await Assert.That(replay.RecordFailure("alice", maxFailedAttempts: 2, lockoutDuration: TimeSpan.FromMinutes(10), now)).IsFalse();
      await Assert.That(replay.RecordFailure("alice", maxFailedAttempts: 2, lockoutDuration: TimeSpan.FromMinutes(10), now)).IsTrue();
      await Assert.That(replay.TryResetFailuresIfNotLockedOut("alice", now)).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(11));
      await Assert.That(replay.TryResetFailuresIfNotLockedOut("alice", clock.GetUtcNow())).IsTrue();
   }

   [Test]
   public async Task MfaReplayStoreResetsExpiredTimeStepBuildOtpAuthUriAcceptsPadded128ByteSecretBase32ZeroesOnFailureAndPhcRejectsZeroCosts()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);
      var totp = new TotpService(replay, timeProvider: clock);
      var secret = RandomNumberGenerator.GetBytes(20);

      var opts15 = new TotpOptions { PeriodSeconds = 15, AllowedBackwardSteps = 1, AllowedForwardSteps = 1 };
      var opts30 = new TotpOptions { PeriodSeconds = 30, AllowedBackwardSteps = 1, AllowedForwardSteps = 1 };

      var code15 = new char[6];
      await Assert.That(totp.TryComputeTotp(secret, code15, out _, options: opts15)).IsTrue();
      var verify15 = totp.VerifyTotp(secret, code15, "user-period-change", opts15);
      await Assert.That(verify15.Failed).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(5));

      var code30 = new char[6];
      await Assert.That(totp.TryComputeTotp(secret, code30, out _, options: opts30)).IsTrue();
      var verify30 = totp.VerifyTotp(secret, code30, "user-period-change", opts30);
      await Assert.That(verify30.Failed).IsFalse();

      var secret128 = RandomNumberGenerator.GetBytes(128);
      var padded128 = Base32Codec.Encode(secret128) + "===";
      var uri = TotpService.BuildOtpAuthUri("Beskar", "alice", padded128);
      await Assert.That(uri).Contains("secret=" + Base32Codec.Encode(secret128));

      var partialBuf = new byte[32];
      var decodeFailed = Base32Codec.TryDecode("JBSWY3DPEHPK3PXP!".AsSpan(), partialBuf, out var written);
      await Assert.That(decodeFailed).IsFalse();
      await Assert.That(written).IsEqualTo(0);
      await Assert.That(partialBuf.All(static b => b == 0)).IsTrue();

      var hasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.Testing);
      var zeroCostRes = hasher.VerifyPassword(
         "Secret!123".AsSpan(),
         "$argon2id$v=19$m=0,t=0,p=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".AsSpan());
      await Assert.That(zeroCostRes.IsValid).IsFalse();
      await Assert.That(zeroCostRes.Error?.Code).IsEqualTo(TokenErrorCode.MalformedToken);
   }

   [Test]
   public async Task ActionTokenValidationEnforcesPostRevocationExpiryForPeekAndConsume()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act-race", clock);
      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock);
      var advancingRevocation = new ClockAdvancingRevocationProvider(clock, TimeSpan.FromMinutes(10));
      var service = new ActionTokenService(sym, consumption, advancingRevocation, timeProvider: clock);

      var issuedRes = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.PasswordReset,
         SubjectId = "user:race",
         Lifetime = TimeSpan.FromMinutes(5)
      });

      if (!issuedRes.HasValue)
      {
         throw new InvalidOperationException("Failed to issue action token.");
      }

      var peekAfterBoundary = service.Validate(issuedRes.Success.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         Consume = false
      });

      await Assert.That(peekAfterBoundary.Failed).IsTrue();
      await Assert.That(peekAfterBoundary.Error.Code).IsEqualTo(TokenErrorCode.Expired);

      var clock2 = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var sym2 = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act-race2", clock2);
      var service2 = new ActionTokenService(
         sym2,
         new InMemoryOneTimeTokenConsumptionStore(clock2),
         new ClockAdvancingRevocationProvider(clock2, TimeSpan.FromMinutes(10)),
         timeProvider: clock2);

      var issued2Res = service2.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "user:race2",
         Lifetime = TimeSpan.FromMinutes(5)
      });

      if (!issued2Res.HasValue)
      {
         throw new InvalidOperationException("Failed to issue second action token.");
      }

      var consumeAfterBoundary = service2.Validate(issued2Res.Success.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification,
         Consume = true
      });

      await Assert.That(consumeAfterBoundary.Failed).IsTrue();
      await Assert.That(consumeAfterBoundary.Error.Code).IsEqualTo(TokenErrorCode.Expired);
   }

   [Test]
   public async Task EncryptedActionTokensDerivePerTokenKeysAndValidateLegacyV1Payloads()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var masterKey = RandomNumberGenerator.GetBytes(32);
      using var sym = new InMemorySymmetricTokenKeyProvider("act-k1", masterKey, clock);
      var service = new ActionTokenService(sym, new InMemoryOneTimeTokenConsumptionStore(clock), timeProvider: clock);

      var tokARes = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "user:aead",
         TokenId = "fixed-token-id",
         EncryptPayload = true,
         Lifetime = TimeSpan.FromMinutes(10)
      });

      var tokBRes = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "user:aead",
         TokenId = "fixed-token-id",
         EncryptPayload = true,
         Lifetime = TimeSpan.FromMinutes(10)
      });

      if (!tokARes.HasValue || !tokBRes.HasValue)
      {
         throw new InvalidOperationException("Failed to issue encrypted action tokens.");
      }

      var partsA = tokARes.Success.Token.Split('.');
      var partsB = tokBRes.Success.Token.Split('.');
      await Assert.That(partsA.Length).IsEqualTo(4);
      await Assert.That(partsA[1]).IsEqualTo("e2");
      await Assert.That(partsB[1]).IsEqualTo("e2");
      await Assert.That(partsA[3]).IsNotEqualTo(partsB[3]);

      var bodyA = Base64Url.DecodeFromChars(partsA[3]);
      var bodyB = Base64Url.DecodeFromChars(partsB[3]);
      await Assert.That(bodyA.AsSpan(0, 24).SequenceEqual(bodyB.AsSpan(0, 24))).IsFalse();

      var valV2 = service.Validate(tokARes.Success.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         RequireEncrypted = true,
         Consume = false
      });
      await Assert.That(valV2.HasValue).IsTrue();

      var now = clock.GetUtcNow();
      var exp = now.AddMinutes(10);
      var headerV1 = "bsk_act.e.act-k1";
      var headerV1Utf8 = Encoding.UTF8.GetBytes(headerV1);
      var infoV1 = Encoding.UTF8.GetBytes($"bsk-action-aead-v1:{headerV1}");
      var legacyKey = new byte[32];
      HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, legacyKey, salt: default, info: infoV1);

      var legacyPayload = Encoding.UTF8.GetBytes(string.Create(
         CultureInfo.InvariantCulture,
         $"{{\"jti\":\"legacy-v1-id\",\"pur\":{(int)ActionTokenPurpose.MagicLinkLogin},\"sub\":\"user:legacy\",\"iat\":{now.UtcTicks},\"exp\":{exp.UtcTicks},\"su\":true,\"mu\":1}}"));
      var legacyNonce = RandomNumberGenerator.GetBytes(12);
      var legacyCipher = new byte[legacyPayload.Length];
      var legacyTag = new byte[16];

      using (var aesGcm = new AesGcm(legacyKey, 16))
      {
         aesGcm.Encrypt(legacyNonce, legacyPayload, legacyCipher, legacyTag, associatedData: headerV1Utf8);
      }

      var legacyRaw = new byte[12 + legacyCipher.Length + 16];
      legacyNonce.CopyTo(legacyRaw, 0);
      legacyCipher.CopyTo(legacyRaw, 12);
      legacyTag.CopyTo(legacyRaw, 12 + legacyCipher.Length);
      var legacyToken = $"{headerV1}.{Base64Url.EncodeToString(legacyRaw)}";

      var valV1 = service.Validate(legacyToken.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         ExpectedSubjectId = "user:legacy",
         RequireEncrypted = true,
         Consume = true
      });
      await Assert.That(valV1.HasValue).IsTrue();
   }

   [Test]
   public async Task TotpAndRecoveryCodeVerificationRejectOversizedPaddedInputs()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "totp-pep", clock);
      var totp = new TotpService(replay, pepper, timeProvider: clock);
      var secret = RandomNumberGenerator.GetBytes(20);

      var validCode = new char[6];
      await Assert.That(totp.TryComputeTotp(secret, validCode, out _)).IsTrue();
      var oversizedOtp = new string(' ', 4096) + new string(validCode);

      var otpRes = totp.VerifyTotp(secret, oversizedOtp.AsSpan());
      await Assert.That(otpRes.Failed).IsTrue();
      await Assert.That(otpRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);

      var hotpRes = totp.VerifyHotp(secret, oversizedOtp.AsSpan(), 0);
      await Assert.That(hotpRes.Failed).IsTrue();
      await Assert.That(hotpRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);

      var recoveryRes = totp.GenerateRecoveryCodes(count: 2);

      if (!recoveryRes.HasValue)
      {
         throw new InvalidOperationException("Failed to generate recovery codes.");
      }

      var oversizedRecovery = new string('-', 4096) + recoveryRes.Success.PlaintextCodes[0];
      var verifyRecovery = totp.VerifyRecoveryCode(oversizedRecovery.AsSpan(), recoveryRes.Success.HashedCodes);
      await Assert.That(verifyRecovery.Failed).IsTrue();
      await Assert.That(verifyRecovery.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
   }

   private sealed class ClockAdvancingRevocationProvider(DeterministicTestClock clock, TimeSpan advanceBy) : ITokenRevocationProvider
   {
      public bool IsRevoked(ReadOnlySpan<char> tokenId)
      {
         clock.Advance(advanceBy);
         return false;
      }

      public void Revoke(string tokenId, DateTimeOffset expiresAtUtc)
      {
      }
   }
}
