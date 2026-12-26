using Beskar.Memory.Results;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class ApiKeyHardeningAndConcurrencyTests
{
   [Test]
   public async Task ZeroGraceRotationRollsBackWhenParentRevokedConcurrentlyAndHandlesUpdateExceptions()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InterceptingApiKeyStore();
      var revocation = new InMemoryTokenRevocationProvider(clock);
      var service = new ApiKeyService(store, pepper, revocation, timeProvider: clock);

      var created = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-1" })).Success;
      var parentId = created.Record.PublicId;

      var revokedDuringRotate = false;
      store.OnBeforeStoreAsync = async _ =>
      {
         if (!revokedDuringRotate)
         {
            revokedDuringRotate = true;
            await service.RevokeAsync(parentId);
         }
      };

      var zeroGraceRes = await service.RotateAsync(parentId, TimeSpan.Zero);
      store.OnBeforeStoreAsync = null;

      await Assert.That(zeroGraceRes.Failed).IsTrue();
      await Assert.That(zeroGraceRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);

      var keysAfterRevokeRace = await store.ListByOwnerAsync("owner-1");
      await Assert.That(keysAfterRevokeRace.Count(static k => k.Status == ApiKeyStatus.Active)).IsEqualTo(0);

      var second = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-2" })).Success;
      var threwOnce = false;
      store.OnBeforeUpdateAsync = rec =>
      {
         if (!threwOnce && rec.PublicId == second.Record.PublicId)
         {
            threwOnce = true;
            throw new IOException("Simulated database write failure.");
         }

         return ValueTask.FromResult<VoidResult<TokenError>?>(null);
      };

      await Assert.That(async () => await service.RotateAsync(second.Record.PublicId, TimeSpan.FromMinutes(10)))
         .Throws<IOException>();
      store.OnBeforeUpdateAsync = null;

      var keysAfterThrow = await store.ListByOwnerAsync("owner-2");
      await Assert.That(keysAfterThrow.Count(static k => k.Status == ApiKeyStatus.Active)).IsEqualTo(1);
      await Assert.That(keysAfterThrow.Single(static k => k.Status == ApiKeyStatus.Active).PublicId)
         .IsEqualTo(second.Record.PublicId);
   }

   [Test]
   public async Task ConcurrentRotationAllowsSingleWinnerAndPreservesConcurrentPepperRehash()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InMemoryApiKeyStore();
      var revocation = new InMemoryTokenRevocationProvider(clock);
      var service = new ApiKeyService(store, pepper, revocation, timeProvider: clock);

      var original = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-race" })).Success;
      using var gate = new ManualResetEventSlim(false);
      var workers = new Task<bool>[8];

      for (var i = 0; i < workers.Length; i++)
      {
         workers[i] = Task.Run(async () =>
         {
            gate.Wait();
            var res = await service.RotateAsync(original.Record.PublicId, TimeSpan.FromMinutes(15));
            return !res.Failed;
         });
      }

      gate.Set();
      var outcomes = await Task.WhenAll(workers);
      await Assert.That(outcomes.Count(static ok => ok)).IsEqualTo(1);

      var ownerKeys = await store.ListByOwnerAsync("owner-race");
      await Assert.That(ownerKeys.Count(static k => k.Status == ApiKeyStatus.Active)).IsEqualTo(1);

      var interceptStore = new InterceptingApiKeyStore();
      var interceptService = new ApiKeyService(
         interceptStore,
         pepper,
         revocation,
         timeProvider: clock,
         options: new ApiKeyOptions { AutoRehashOnPepperRotation = true });
      var keyForRehash = (await interceptService.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-rehash" })).Success;
      var rotatedPepperId = pepper.RotateRandom(32, "pep");

      var rehashedDuringRotate = false;
      interceptStore.OnBeforeStoreAsync = async _ =>
      {
         if (!rehashedDuringRotate)
         {
            rehashedDuringRotate = true;
            var valRes = await interceptService.ValidateAsync(keyForRehash.PlaintextKey.AsMemory());
            if (valRes.Failed)
            {
               throw new InvalidOperationException("Expected key validation to trigger pepper rehash.");
            }
         }
      };

      var rotateRes = await interceptService.RotateAsync(keyForRehash.Record.PublicId, TimeSpan.FromMinutes(15));
      interceptStore.OnBeforeStoreAsync = null;
      await Assert.That(rotateRes.Failed).IsFalse();

      var updatedOld = await interceptStore.FindDirectAsync(keyForRehash.Record.PublicId);
      await Assert.That(updatedOld).IsNotNull();
      await Assert.That(updatedOld!.PepperKeyId).IsEqualTo(rotatedPepperId);
   }

   [Test]
   public async Task ValidateAsyncDoesNotRevealRevocationStatusBeforeSecretVerification()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InMemoryApiKeyStore();
      var revocation = new InMemoryTokenRevocationProvider(clock);
      var service = new ApiKeyService(store, pepper, revocation, timeProvider: clock);

      var issued = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-sec" })).Success;
      await service.RevokeAsync(issued.Record.PublicId);

      const string revokedJwtJti = "revokedJwtId9876543210";
      revocation.Revoke(revokedJwtJti, clock.GetUtcNow().AddHours(1));

      var forgedKnownId = BuildSignedChecksumKey("bsk", "live", issued.Record.PublicId, "WrongSecret0123456789ABCDEF");
      var forgedKnownRes = await service.ValidateAsync(forgedKnownId.AsMemory());
      await Assert.That(forgedKnownRes.Failed).IsTrue();
      await Assert.That(forgedKnownRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var forgedJwtId = BuildSignedChecksumKey("bsk", "live", revokedJwtJti, "DummySecret0123456789ABCDEF");
      var forgedJwtRes = await service.ValidateAsync(forgedJwtId.AsMemory());
      await Assert.That(forgedJwtRes.Failed).IsTrue();
      await Assert.That(forgedJwtRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var realRevokedRes = await service.ValidateAsync(issued.PlaintextKey.AsMemory());
      await Assert.That(realRevokedRes.Failed).IsTrue();
      await Assert.That(realRevokedRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
   }

   [Test]
   public async Task RotateRejectsExpiredStatusOptionsAreValidatedAndRevokeAllContinuesAcrossMissingKeys()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InterceptingApiKeyStore();
      var revocation = new InMemoryTokenRevocationProvider(clock);

      await Assert.That(() => new ApiKeyService(store, pepper, options: new ApiKeyOptions { DefaultRevocationLifetime = TimeSpan.Zero }))
         .Throws<ArgumentOutOfRangeException>();

      await Assert.That(() => new ApiKeyService(store, pepper, options: new ApiKeyOptions { LastUsedUpdateInterval = TimeSpan.FromSeconds(-1) }))
         .Throws<ArgumentOutOfRangeException>();

      await Assert.That(() => new ApiKeyService(store, pepper, options: new ApiKeyOptions { MaxKeyLength = 10 }))
         .Throws<ArgumentOutOfRangeException>();

      var maxLifeService = new ApiKeyService(
         store,
         pepper,
         revocation,
         timeProvider: clock,
         options: new ApiKeyOptions { DefaultRevocationLifetime = TimeSpan.MaxValue });

      var keyA = (await maxLifeService.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-exp" })).Success;
      var expiredRecord = keyA.Record with { Status = ApiKeyStatus.Expired, ExpiresAtUtc = null };
      await store.UpdateAsync(expiredRecord);

      var rotateExpired = await maxLifeService.RotateAsync(keyA.Record.PublicId, TimeSpan.FromMinutes(10));
      await Assert.That(rotateExpired.Failed).IsTrue();
      await Assert.That(rotateExpired.Error.Code).IsEqualTo(TokenErrorCode.Expired);

      var keyB = (await maxLifeService.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-all" })).Success;
      var keyC = (await maxLifeService.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-all" })).Success;

      store.OnFindByPublicIdAsync = async id =>
      {
         if (id == keyB.Record.PublicId)
         {
            return null;
         }

         return await store.FindDirectAsync(id);
      };

      var revokeAllRes = await maxLifeService.RevokeAllForOwnerAsync("owner-all");
      store.OnFindByPublicIdAsync = null;

      await Assert.That(revokeAllRes.Failed).IsFalse();
      await Assert.That(revokeAllRes.Success).IsEqualTo(1);

      var keyCRecord = await store.FindDirectAsync(keyC.Record.PublicId);
      await Assert.That(keyCRecord!.Status).IsEqualTo(ApiKeyStatus.Revoked);
   }

   [Test]
   public async Task ValidateAsyncNormalizesExpectedPrefixCaseAndEnforcesCustomEnvironmentLabel()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var service = new ApiKeyService(new InMemoryApiKeyStore(), pepper, timeProvider: clock);

      var issued = (await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "owner-prefix",
         Prefix = "MyApp",
         Environment = ApiKeyEnvironment.Custom,
         CustomEnvironmentLabel = "eu-prod"
      })).Success;

      var validated = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedPrefix = "MyApp",
         ExpectedEnvironment = ApiKeyEnvironment.Custom,
         ExpectedCustomEnvironmentLabel = "EU-PROD"
      });
      await Assert.That(validated.Failed).IsFalse();

      var wrongCustomEnv = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedPrefix = "MyApp",
         ExpectedEnvironment = ApiKeyEnvironment.Custom,
         ExpectedCustomEnvironmentLabel = "us-prod"
      });
      await Assert.That(wrongCustomEnv.Failed).IsTrue();
      await Assert.That(wrongCustomEnv.Error.Code).IsEqualTo(TokenErrorCode.PrefixMismatch);
   }

   [Test]
   public async Task ApiKeyServiceFailsClosedOnUndefinedStatusEnforcesMaxKeyLengthAndUnifiesInvalidSignatureMessages()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InterceptingApiKeyStore();
      var service = new ApiKeyService(store, pepper, timeProvider: clock, options: new ApiKeyOptions { MaxKeyLength = 60 });

      var stagingRes = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "owner-len",
         Environment = ApiKeyEnvironment.Staging
      });
      await Assert.That(stagingRes.Failed).IsTrue();
      await Assert.That(stagingRes.Error.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);

      var longPrefixRes = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "owner-len",
         Prefix = "acme-corp"
      });
      await Assert.That(longPrefixRes.Failed).IsTrue();
      await Assert.That(longPrefixRes.Error.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);

      var liveKey = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-ok" })).Success;

      var unknownKey = BuildSignedChecksumKey("bsk", "live", "ZZZZZZZZZZZZ", "0123456789abcdef0123456789abcdef");
      var secretPos = liveKey.PlaintextKey.IndexOf(liveKey.Record.PublicId, StringComparison.Ordinal) + liveKey.Record.PublicId.Length + 1;
      var wrongSecret = liveKey.PlaintextKey.Substring(secretPos, 32);
      var tamperedSecret = (wrongSecret[0] == 'A' ? 'B' : 'A') + wrongSecret[1..];
      var badSecretKey = BuildSignedChecksumKey("bsk", "live", liveKey.Record.PublicId, tamperedSecret);

      var unknownRes = await service.ValidateAsync(unknownKey.AsMemory());
      var badSecretRes = await service.ValidateAsync(badSecretKey.AsMemory());
      await Assert.That(unknownRes.Failed).IsTrue();
      await Assert.That(badSecretRes.Failed).IsTrue();
      await Assert.That(unknownRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
      await Assert.That(badSecretRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
      await Assert.That(unknownRes.Error.Message).IsEqualTo(badSecretRes.Error.Message);

      store.OnFindByPublicIdAsync = async id =>
      {
         var rec = await store.FindDirectAsync(id);
         return rec is null ? null : rec with { Status = (ApiKeyStatus)0 };
      };

      var undefinedStatusRes = await service.ValidateAsync(liveKey.PlaintextKey.AsMemory());
      store.OnFindByPublicIdAsync = null;
      await Assert.That(undefinedStatusRes.Failed).IsTrue();
      await Assert.That(undefinedStatusRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
   }

   [Test]
   public async Task RotateAsyncRejectsKeysRevokedInRevocationProviderAndEnforcesAbstractStoreContracts()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "rot-rev", clock);
      var store = new InMemoryApiKeyStore();
      var revocations = new InMemoryTokenRevocationProvider(clock);
      var service = new ApiKeyService(store, pepper, revocations, timeProvider: clock);

      var issued = (await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "owner-1",
         TenantId = "acme",
         Scopes = ["orders:read"]
      })).Success;

      revocations.Revoke(issued.Record.PublicId, clock.GetUtcNow().AddHours(1));

      var rotateRes = await service.RotateAsync(issued.Record.PublicId, TimeSpan.FromMinutes(10));
      var ownerKeys = await store.ListByOwnerAsync("owner-1", "acme");

      await Assert.That(rotateRes.Failed).IsTrue();
      await Assert.That(rotateRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That(ownerKeys.Count).IsEqualTo(1);
      await Assert.That(typeof(IApiKeyStore).GetMethod(nameof(IApiKeyStore.TryTransitionStatusAsync))!.IsAbstract).IsTrue();
      await Assert.That(typeof(IMfaReplayStore).GetMethod(nameof(IMfaReplayStore.TryResetFailuresIfNotLockedOut))!.IsAbstract).IsTrue();
   }

   private static string BuildSignedChecksumKey(string prefix, string env, string publicId, string secret)
   {
      var body = $"{prefix}_{env}_{publicId}_{secret}";
      var crc = Crc32Checksum.ComputeAscii(body.AsSpan());
      Span<char> checksum = stackalloc char[ApiKeyParser.ChecksumLength];
      Base62Codec.EncodeUInt32Fixed6(crc, checksum);
      return body + new string(checksum);
   }
}
