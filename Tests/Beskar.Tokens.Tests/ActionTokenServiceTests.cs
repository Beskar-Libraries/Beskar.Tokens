using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class ActionTokenServiceTests
{
   [Test]
   public async Task EncryptedAndSignedActionTokensEnforcePurposeBindingRotationAndConcurrentSingleUseAtomicity()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var keys = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act", clock);
      var store = new InMemoryOneTimeTokenConsumptionStore(clock);
      var rev = new InMemoryTokenRevocationProvider(clock);
      var svc = new ActionTokenService(keys, store, rev, timeProvider: clock);

      var encrypted = svc.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "user-55",
         TenantId = "tenant-9",
         Target = "secret.person@acme.io",
         EncryptPayload = true,
         SingleUse = true,
         BindingContext = "session-xyz-99",
         Lifetime = TimeSpan.FromMinutes(15)
      }).Success;

      await Assert.That(encrypted.Token.Contains("secret.person", StringComparison.OrdinalIgnoreCase)).IsFalse();

      keys.RotateRandom(32, "act");

      var wrongPurpose = svc.Validate(encrypted.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = "session-xyz-99"
      });
      await Assert.That(wrongPurpose.Error.Code).IsEqualTo(TokenErrorCode.PurposeMismatch);

      var wrongBinding = svc.Validate(encrypted.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         BindingContext = "different-session"
      });
      await Assert.That(wrongBinding.Error.Code).IsEqualTo(TokenErrorCode.BindingMismatch);

      var peekOk = svc.Validate(encrypted.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         ExpectedSubjectId = "user-55",
         ExpectedTarget = "SECRET.PERSON@ACME.IO",
         BindingContext = "session-xyz-99",
         Consume = false
      });
      await Assert.That(peekOk.Failed).IsFalse();

      var winners = 0;
      var alreadyConsumed = 0;
      var barrier = new Barrier(32);

      var tasks = new Task[32];

      for (var i = 0; i < tasks.Length; i++)
      {
         tasks[i] = Task.Run(() =>
         {
            barrier.SignalAndWait();
            var res = svc.Validate(encrypted.Token.AsSpan(), new ActionTokenVerificationRequest
            {
               ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
               ExpectedSubjectId = "user-55",
               ExpectedTarget = "secret.person@acme.io",
               BindingContext = "session-xyz-99",
               Consume = true
            });

            if (!res.Failed)
            {
               Interlocked.Increment(ref winners);
            }
            else if (res.Error.Code == TokenErrorCode.AlreadyConsumed)
            {
               Interlocked.Increment(ref alreadyConsumed);
            }
         });
      }

      await Task.WhenAll(tasks);
      await Assert.That(winners).IsEqualTo(1);
      await Assert.That(alreadyConsumed).IsEqualTo(31);

      var signedMulti = svc.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.Custom,
         CustomPurpose = "workspace-join",
         SubjectId = "user-55",
         EncryptPayload = false,
         SingleUse = false,
         MaxUses = 2,
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success;

      var verifyReq = new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.Custom,
         ExpectedCustomPurpose = "workspace-join",
         Consume = true
      };

      await Assert.That(svc.Validate(signedMulti.Token.AsSpan(), verifyReq).Failed).IsFalse();
      await Assert.That(svc.Validate(signedMulti.Token.AsSpan(), verifyReq).Failed).IsFalse();
      await Assert.That(svc.Validate(signedMulti.Token.AsSpan(), verifyReq).Error.Code).IsEqualTo(TokenErrorCode.AlreadyConsumed);

      var revocable = svc.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "user-55",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success;

      svc.Revoke(revocable.Payload.TokenId, revocable.Payload.ExpiresAtUtc);
      var afterRevoke = svc.Validate(revocable.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification
      });
      await Assert.That(afterRevoke.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
   }

   [Test]
   public async Task BoundedConsumptionAndRevocationStoresFailClosedUnderActiveEvictionPressure()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var exp = clock.GetUtcNow().AddHours(1);

      var revStore = new InMemoryTokenRevocationProvider(clock, maxEntries: 64, failClosedOnActiveEviction: true);

      for (var i = 0; i < 80; i++)
      {
         revStore.Revoke($"tok-{i}", exp);
      }

      await Assert.That(revStore.EvictedActiveCount).IsGreaterThan(0L);
      await Assert.That(revStore.ActiveEvictionWatermarkUtc).IsNotNull();
      await Assert.That(revStore.IsRevoked("brand-new-token".AsSpan())).IsTrue();

      clock.Advance(TimeSpan.FromHours(2));
      await Assert.That(revStore.IsRevoked("brand-new-token".AsSpan())).IsFalse();

      var consumptionStore = new InMemoryOneTimeTokenConsumptionStore(clock, maxEntries: 64, failClosedOnActiveEviction: true);
      var exp2 = clock.GetUtcNow().AddHours(1);

      for (var i = 0; i < 80; i++)
      {
         consumptionStore.TryConsume($"act-{i}", 1, exp2);
      }

      await Assert.That(consumptionStore.EvictedActiveCount).IsGreaterThan(0L);
      await Assert.That(consumptionStore.TryConsume("fresh-token", 1, exp2)).IsFalse();

      clock.Advance(TimeSpan.FromHours(2));
      await Assert.That(consumptionStore.TryConsume("fresh-token-after-watermark", 1, clock.GetUtcNow().AddMinutes(5))).IsTrue();
   }
}
