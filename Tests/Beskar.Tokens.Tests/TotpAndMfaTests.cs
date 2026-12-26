using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class TotpAndMfaTests
{
   [Test]
   public async Task TotpEnforcesReplayBlockingBackwardStepRejectionBruteForceLockoutAndRecoveryCodes()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "mfa", clock);
      var opts = new TotpOptions
      {
         Digits = 6,
         PeriodSeconds = 30,
         AllowedBackwardSteps = 1,
         AllowedForwardSteps = 1,
         MaxFailedAttempts = 3,
         LockoutDuration = TimeSpan.FromMinutes(10)
      };

      var svc = new TotpService(replay, pepper, timeProvider: clock, defaultOptions: opts);

      var badIssuer = svc.CreateEnrollment("Bad:Issuer", "alice@acme.io");
      await Assert.That(badIssuer.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var enrollment = svc.CreateEnrollment("Beskar Cloud", "alice+dev@acme.io").Success;
      await Assert.That(enrollment.OtpAuthUri.StartsWith("otpauth://totp/Beskar%20Cloud:alice%2Bdev%40acme.io?", StringComparison.Ordinal)).IsTrue();

      var secret = new byte[32];
      await Assert.That(Base32Codec.TryDecode(enrollment.SecretBase32.AsSpan(), secret, out var secretLen)).IsTrue();
      var secretSlice = secret[..secretLen];

      var prevCode = new char[6];
      var currentCode = new char[6];
      svc.TryComputeTotp(secretSlice, prevCode, out _, clock.GetUtcNow().AddSeconds(-30), opts);
      svc.TryComputeTotp(secretSlice, currentCode, out _, clock.GetUtcNow(), opts);

      var firstOk = svc.VerifyTotp(secretSlice, currentCode, "tenant1:alice", opts);
      await Assert.That(firstOk.Failed).IsFalse();
      await Assert.That(firstOk.Success.StepOffset).IsEqualTo(0);

      var sameStepReplay = svc.VerifyTotp(secretSlice, currentCode, "tenant1:alice", opts);
      await Assert.That(sameStepReplay.Error.Code).IsEqualTo(TokenErrorCode.ReplayDetected);

      var olderStepReplay = svc.VerifyTotp(secretSlice, prevCode, "tenant1:alice", opts);
      await Assert.That(olderStepReplay.Error.Code).IsEqualTo(TokenErrorCode.ReplayDetected);

      var fail1 = svc.VerifyTotp(secretSlice, "000000".AsSpan(), "tenant1:bob", opts);
      var fail2 = svc.VerifyTotp(secretSlice, "000000".AsSpan(), "tenant1:bob", opts);
      var fail3 = svc.VerifyTotp(secretSlice, "000000".AsSpan(), "tenant1:bob", opts);
      await Assert.That(fail1.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
      await Assert.That(fail2.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
      await Assert.That(fail3.Error.Code).IsEqualTo(TokenErrorCode.LockedOut);

      var lockedEvenWithValid = svc.VerifyTotp(secretSlice, currentCode, "tenant1:bob", opts);
      await Assert.That(lockedEvenWithValid.Error.Code).IsEqualTo(TokenErrorCode.LockedOut);

      clock.Advance(TimeSpan.FromMinutes(11));
      svc.TryComputeTotp(secretSlice, currentCode, out _, clock.GetUtcNow(), opts);
      var unlocked = svc.VerifyTotp(secretSlice, currentCode, "tenant1:bob", opts);
      await Assert.That(unlocked.Failed).IsFalse();

      var batch = svc.GenerateRecoveryCodes(count: 4).Success;
      await Assert.That(batch.PlaintextCodes.Length).IsEqualTo(4);

      var noisyInput = batch.PlaintextCodes[2].ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal);
      var matchRes = svc.VerifyRecoveryCode(noisyInput.AsSpan(), batch.HashedCodes, "tenant1:alice");
      await Assert.That(matchRes.Failed).IsFalse();
      await Assert.That(matchRes.Success).IsEqualTo(2);

      batch.HashedCodes[2] = batch.HashedCodes[2] with { IsConsumed = true, ConsumedAtUtc = clock.GetUtcNow() };
      var reuseRes = svc.VerifyRecoveryCode(batch.PlaintextCodes[2].AsSpan(), batch.HashedCodes, "tenant1:alice");
      await Assert.That(reuseRes.Error.Code).IsEqualTo(TokenErrorCode.AlreadyConsumed);
   }

   [Test]
   public async Task InMemoryMfaReplayStoreResetsExpiredFailureWindowsAndRejectsExpiredReplayRetention()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);

      await Assert.That(replay.TryConsumeTimeStep("user-exp", 100, clock.GetUtcNow())).IsFalse();
      await Assert.That(replay.TryConsumeTimeStep("user-exp", 100, clock.GetUtcNow().AddSeconds(-1))).IsFalse();
      await Assert.That(replay.TryConsumeTimeStep("user-exp", 100, clock.GetUtcNow().AddSeconds(60))).IsTrue();
      await Assert.That(replay.TryConsumeTimeStep("user-exp", 100, clock.GetUtcNow().AddSeconds(60))).IsFalse();

      var lockout = TimeSpan.FromMinutes(10);
      await Assert.That(replay.RecordFailure("user-stale", 3, lockout, clock.GetUtcNow())).IsFalse();
      await Assert.That(replay.RecordFailure("user-stale", 3, lockout, clock.GetUtcNow())).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(11));

      await Assert.That(replay.RecordFailure("user-stale", 3, lockout, clock.GetUtcNow())).IsFalse();
      await Assert.That(replay.IsLockedOut("user-stale", clock.GetUtcNow(), out _)).IsFalse();
   }

   [Test]
   public async Task TotpVerifyResetsFailuresOnCustomReplayStoreWhenReplayProtectionIsEnabled()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var customStore = new SplitResponsibilityMfaReplayStore();
      var opts = new TotpOptions
      {
         Digits = 6,
         PeriodSeconds = 30,
         EnforceReplayProtection = true,
         MaxFailedAttempts = 3,
         LockoutDuration = TimeSpan.FromMinutes(10)
      };
      var svc = new TotpService(customStore, timeProvider: clock, defaultOptions: opts);
      var secret = new byte[20];
      secret.AsSpan().Fill(0x42);

      var code = new char[6];
      svc.TryComputeTotp(secret, code, out _, clock.GetUtcNow(), opts);

      _ = svc.VerifyTotp(secret, "000000".AsSpan(), "u:split", opts);
      _ = svc.VerifyTotp(secret, "000000".AsSpan(), "u:split", opts);
      await Assert.That(customStore.Failures).IsEqualTo(2);

      var verified = svc.VerifyTotp(secret, code, "u:split", opts);
      await Assert.That(verified.Failed).IsFalse();
      await Assert.That(customStore.Failures).IsEqualTo(0);
   }

   [Test]
   public async Task VerifyTotpFailsClosedWhenAtomicResetDetectsConcurrentLockoutWithReplayProtectionEnabled()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var customStore = new SplitResponsibilityMfaReplayStore { FailResetWithLockout = true };
      var opts = new TotpOptions { Digits = 6, PeriodSeconds = 30, EnforceReplayProtection = true };
      var svc = new TotpService(customStore, timeProvider: clock, defaultOptions: opts);
      var secret = new byte[20];
      secret.AsSpan().Fill(0x55);
      var code = new char[6];
      svc.TryComputeTotp(secret, code, out _, clock.GetUtcNow(), opts);

      var verified = svc.VerifyTotp(secret, code, "u:concurrent-lock", opts);

      await Assert.That(verified.Failed).IsTrue();
      await Assert.That(verified.Error.Code).IsEqualTo(TokenErrorCode.LockedOut);
   }

   [Test]
   public async Task MfaReplayStoreDoesNotShortenActiveLockoutWithShorterDuration()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var replay = new InMemoryMfaReplayStore(clock);

      await Assert.That(replay.RecordFailure("u:lock", 1, TimeSpan.FromMinutes(30), clock.GetUtcNow())).IsTrue();
      await Assert.That(replay.RecordFailure("u:lock", 1, TimeSpan.FromMinutes(1), clock.GetUtcNow())).IsTrue();

      var locked = replay.IsLockedOut("u:lock", clock.GetUtcNow().AddMinutes(10), out var lockoutUntil);
      await Assert.That(locked).IsTrue();
      await Assert.That(lockoutUntil).IsEqualTo(clock.GetUtcNow().AddMinutes(30));
   }

   private sealed class SplitResponsibilityMfaReplayStore : IMfaReplayStore
   {
      private long _lastStep = long.MinValue;

      public int Failures { get; private set; }

      public bool FailResetWithLockout { get; set; }

      public bool IsLockedOut(string subjectKey, DateTimeOffset nowUtc, out DateTimeOffset? lockoutEndsAtUtc)
      {
         lockoutEndsAtUtc = null;
         return false;
      }

      public bool TryConsumeTimeStep(string subjectKey, long timeStep, DateTimeOffset expiresAtUtc)
      {
         if (timeStep <= _lastStep)
         {
            return false;
         }

         _lastStep = timeStep;
         return true;
      }

      public bool RecordFailure(string subjectKey, int maxFailedAttempts, TimeSpan lockoutDuration, DateTimeOffset nowUtc)
      {
         Failures++;
         return false;
      }

      public void ResetFailures(string subjectKey)
         => Failures = 0;

      public bool TryResetFailuresIfNotLockedOut(string subjectKey, DateTimeOffset nowUtc)
      {
         if (FailResetWithLockout)
         {
            return false;
         }

         Failures = 0;
         return true;
      }
   }
}
