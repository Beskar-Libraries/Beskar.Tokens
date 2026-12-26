using System.Globalization;
using System.Security.Cryptography;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class ApiKeyAndStoreComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments(ApiKeyEnvironment.Live, null, "live")]
   [Arguments(ApiKeyEnvironment.Test, null, "test")]
   [Arguments(ApiKeyEnvironment.Sandbox, null, "sandbox")]
   [Arguments(ApiKeyEnvironment.Dev, null, "dev")]
   [Arguments(ApiKeyEnvironment.Staging, null, "staging")]
   [Arguments(ApiKeyEnvironment.Custom, "canary-eu", "canary-eu")]
   [Arguments(ApiKeyEnvironment.Custom, "  PARTNER-1  ", "partner-1")]
   public async Task ApiKeyParserResolvesAndRoundTripsAllEnvironments(
      ApiKeyEnvironment env,
      string? customLabel,
      string expectedSegment)
   {
      var segment = ApiKeyParser.ResolveEnvironmentSegment(env, customLabel);
      await Assert.That(segment).IsEqualTo(expectedSegment);

      var raw = BuildValidApiKey("bsk", segment, "pub123456", "SecretPayloadValue1234567890");
      var parsedOk = ApiKeyParser.TryParse(raw.AsSpan(), out var parsed, out var err);
      var parsedPrefix = parsed.Prefix.ToString();
      var parsedEnvSeg = parsed.EnvironmentSegment.ToString();
      var parsedEnv = parsed.Environment;
      var parsedPublicId = parsed.PublicId.ToString();
      var parsedSecret = parsed.Secret.ToString();

      await Assert.That(parsedOk).IsTrue();
      await Assert.That(err).IsEqualTo(TokenErrorCode.None);
      await Assert.That(parsedPrefix).IsEqualTo("bsk");
      await Assert.That(parsedEnvSeg).IsEqualTo(expectedSegment);
      await Assert.That(parsedEnv).IsEqualTo(env);
      await Assert.That(parsedPublicId).IsEqualTo("pub123456");
      await Assert.That(parsedSecret).IsEqualTo("SecretPayloadValue1234567890");
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   [Arguments("live")]
   [Arguments("test")]
   [Arguments("sandbox")]
   [Arguments("dev")]
   [Arguments("staging")]
   [Arguments("bad_label")]
   [Arguments("bad label")]
   [Arguments("bad!label")]
   [Arguments("aaaaaaaaaaaaaaaaaaaaaaaaa")]
   public async Task ApiKeyParserRejectsInvalidCustomEnvironmentLabels(string invalidLabel)
   {
      var threw = false;

      try
      {
         _ = ApiKeyParser.ResolveEnvironmentSegment(ApiKeyEnvironment.Custom, invalidLabel);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments("", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_pub123456", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_short_SecretPayloadValue1234567890000000", TokenErrorCode.MalformedToken)]
   [Arguments("BSK_live_pub123456_SecretPayloadValue1234567890000000", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_LIVE_pub123456_SecretPayloadValue1234567890000000", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_pub-123456_SecretPayloadValue1234567890000000", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_pub123456_short000000", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_pub123456_Secret_Extra_Value1234567890000000", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_pub123456_SecretPayloadValue1234567890zzzzzz", TokenErrorCode.ChecksumMismatch)]
   [Arguments("bsk_live_pub123456_SecretPayloadValue1234567890 00000", TokenErrorCode.MalformedToken)]
   [Arguments("bsk_live_pub123456_SecretPayloadValue1234567890\n00000", TokenErrorCode.MalformedToken)]
   public async Task ApiKeyParserRejectsMalformedKeysAndInvalidChecksums(string rawKey, TokenErrorCode expectedCode)
   {
      var ok = ApiKeyParser.TryParse(rawKey.AsSpan(), out _, out var err);

      await Assert.That(ok).IsFalse();
      await Assert.That(err).IsEqualTo(expectedCode);
   }

   [Test]
   [Arguments(0)]
   [Arguments(4)]
   [Arguments(10)]
   [Arguments(25)]
   [Arguments(45)]
   public async Task ApiKeyParserDetectsSingleCharacterCorruptionAtAnyPosition(int corruptIndex)
   {
      var raw = BuildValidApiKey("bsk", "live", "pub123456789", "SecretPayloadValue1234567890");
      var chars = raw.ToCharArray();
      var idx = Math.Min(corruptIndex, chars.Length - 1);
      chars[idx] = chars[idx] == 'a' ? 'b' : 'a';

      var ok = ApiKeyParser.TryParse(chars, out _, out var err);

      await Assert.That(ok).IsFalse();
      await Assert.That(err is TokenErrorCode.ChecksumMismatch or TokenErrorCode.MalformedToken).IsTrue();
   }

   [Test]
   [Arguments(ApiKeyEnvironment.Live, ApiKeyEnvironment.Test, TokenErrorCode.PrefixMismatch)]
   [Arguments(ApiKeyEnvironment.Test, ApiKeyEnvironment.Live, TokenErrorCode.PrefixMismatch)]
   [Arguments(ApiKeyEnvironment.Staging, ApiKeyEnvironment.Dev, TokenErrorCode.PrefixMismatch)]
   [Arguments(ApiKeyEnvironment.Sandbox, ApiKeyEnvironment.Live, TokenErrorCode.PrefixMismatch)]
   public async Task ApiKeyServiceEnforcesEnvironmentPrefixScopesCidrsAndOrigins(
      ApiKeyEnvironment issuedEnv,
      ApiKeyEnvironment expectedEnv,
      TokenErrorCode mismatchCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "ap", clock);
      var store = new InMemoryApiKeyStore();
      var service = new ApiKeyService(
         store,
         pepper,
         timeProvider: clock,
         options: new ApiKeyOptions { AutoRehashOnPepperRotation = true });

      var issued = (await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:billing",
         TenantId = "acme",
         Name = "Billing Worker",
         Prefix = "pay",
         Environment = issuedEnv,
         Scopes = ["invoices:read", "invoices:write"],
         AllowedCidrs = ["10.20.0.0/16", "2001:db8::/32"],
         AllowedOrigins = ["https://app.acme.test"]
      })).Success!;

      var wrongEnv = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedEnvironment = expectedEnv
      });
      await Assert.That(wrongEnv.Error.Code).IsEqualTo(mismatchCode);

      var wrongPrefix = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedPrefix = "other"
      });
      await Assert.That(wrongPrefix.Error.Code).IsEqualTo(TokenErrorCode.PrefixMismatch);

      var missingScope = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedPrefix = "PAY",
         ExpectedEnvironment = issuedEnv,
         RequiredScopes = ["invoices:delete"],
         RemoteIpAddress = "10.20.1.5",
         Origin = "https://app.acme.test"
      });
      await Assert.That(missingScope.Error.Code).IsEqualTo(TokenErrorCode.ScopeInsufficient);

      var badIp = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "192.168.1.5",
         Origin = "https://app.acme.test"
      });
      await Assert.That(badIp.Error.Code).IsEqualTo(TokenErrorCode.OriginNotAllowed);

      var badOrigin = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.20.1.5",
         Origin = "https://evil.test"
      });
      await Assert.That(badOrigin.Error.Code).IsEqualTo(TokenErrorCode.OriginNotAllowed);

      var ok = await service.ValidateAsync(issued.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedPrefix = "PAY",
         ExpectedEnvironment = issuedEnv,
         RequiredScopes = ["invoices:read"],
         RemoteIpAddress = "::ffff:10.20.9.9",
         Origin = "https://app.acme.test"
      });
      await Assert.That(ok.Failed).IsFalse();
      await Assert.That(ok.Success!.Record.OwnerId).IsEqualTo("svc:billing");
      await Assert.That(ok.Success.Record.TenantId).IsEqualTo("acme");
   }

   [Test]
   public async Task ApiKeyServiceLastUsedThrottlingAndGracePeriodBoundariesWorkDeterministically()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "ap", clock);
      var store = new InMemoryApiKeyStore();
      var service = new ApiKeyService(
         store,
         pepper,
         timeProvider: clock,
         options: new ApiKeyOptions { LastUsedUpdateInterval = TimeSpan.FromMinutes(5) });

      var created = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "u1" })).Success!;

      var first = await service.ValidateAsync(created.PlaintextKey.AsMemory(), new ApiKeyValidationRequest { UpdateLastUsed = true });
      await Assert.That(first.Failed).IsFalse();
      await Assert.That((await store.FindByPublicIdAsync(created.Record.PublicId))!.LastUsedAtUtc).IsEqualTo(BaseTime);

      clock.Advance(TimeSpan.FromMinutes(2));
      await service.ValidateAsync(created.PlaintextKey.AsMemory(), new ApiKeyValidationRequest { UpdateLastUsed = true });
      await Assert.That((await store.FindByPublicIdAsync(created.Record.PublicId))!.LastUsedAtUtc).IsEqualTo(BaseTime);

      clock.Advance(TimeSpan.FromMinutes(3));
      await service.ValidateAsync(created.PlaintextKey.AsMemory(), new ApiKeyValidationRequest { UpdateLastUsed = false });
      await Assert.That((await store.FindByPublicIdAsync(created.Record.PublicId))!.LastUsedAtUtc).IsEqualTo(BaseTime);

      await service.ValidateAsync(created.PlaintextKey.AsMemory(), new ApiKeyValidationRequest { UpdateLastUsed = true });
      await Assert.That((await store.FindByPublicIdAsync(created.Record.PublicId))!.LastUsedAtUtc).IsEqualTo(BaseTime.AddMinutes(5));

      var rotated = (await service.RotateAsync(created.Record.PublicId, TimeSpan.FromMinutes(10))).Success!;
      clock.Advance(TimeSpan.FromMinutes(10) - TimeSpan.FromTicks(1));
      var stillInGrace = await service.ValidateAsync(created.PlaintextKey.AsMemory());
      await Assert.That(stillInGrace.Failed).IsFalse();

      clock.Advance(TimeSpan.FromTicks(1));
      var pastGrace = await service.ValidateAsync(created.PlaintextKey.AsMemory());
      await Assert.That(pastGrace.Error.Code).IsEqualTo(TokenErrorCode.Expired);

      var successorOk = await service.ValidateAsync(rotated.PlaintextKey.AsMemory());
      await Assert.That(successorOk.Failed).IsFalse();
   }

   [Test]
   public async Task ApiKeyServiceRehashesOnPepperRotationAndRevokesAllKeysForOwner()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "ap", clock);
      var store = new InMemoryApiKeyStore();
      var service = new ApiKeyService(
         store,
         pepper,
         timeProvider: clock,
         options: new ApiKeyOptions { AutoRehashOnPepperRotation = true });

      var key1 = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-1" })).Success!;
      var key2 = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-1" })).Success!;
      var otherOwner = (await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "owner-2" })).Success!;

      var oldPepperId = key1.Record.PepperKeyId;
      var newPepperId = pepper.RotateRandom(32, "ap");

      var validated = await service.ValidateAsync(key1.PlaintextKey.AsMemory());
      await Assert.That(validated.Failed).IsFalse();
      await Assert.That((await store.FindByPublicIdAsync(key1.Record.PublicId))!.PepperKeyId).IsEqualTo(newPepperId);
      await Assert.That(newPepperId).IsNotEqualTo(oldPepperId);

      var revokedCount = await service.RevokeAllForOwnerAsync("owner-1");
      await Assert.That(revokedCount.Failed).IsFalse();
      await Assert.That(revokedCount.Success).IsEqualTo(2);

      await Assert.That((await service.ValidateAsync(key1.PlaintextKey.AsMemory())).Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That((await service.ValidateAsync(key2.PlaintextKey.AsMemory())).Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That((await service.ValidateAsync(otherOwner.PlaintextKey.AsMemory())).Failed).IsFalse();
   }

   [Test]
   [Arguments(0)]
   [Arguments(15)]
   [Arguments(31)]
   [Arguments(129)]
   public async Task InMemorySymmetricKeyProviderRejectsInvalidKeyMaterialLengths(int invalidKeyLength)
   {
      using var provider = new InMemorySymmetricTokenKeyProvider(new DeterministicTestClock(BaseTime));
      var threw = false;

      try
      {
         provider.AddOrRotateKey("k1", new byte[invalidKeyLength]);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task InMemorySymmetricKeyProviderHandlesLifecycleCloneExpiryRevocationAndDisposal()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var provider = new InMemorySymmetricTokenKeyProvider(clock);

      var keyA = new byte[32];
      var keyB = new byte[64];
      Array.Fill(keyA, (byte)0x11);
      Array.Fill(keyB, (byte)0x22);

      provider.AddOrRotateKey("k-a", keyA, makeActive: true, expiresAtUtc: BaseTime.AddMinutes(10));
      provider.AddOrRotateKey("k-b", keyB, makeActive: true);

      var activeBuf = new byte[64];
      var activeExport = provider.TryExportActiveKey(activeBuf, out var activeKeyId, out var activeLen);
      await Assert.That(activeExport.Failed).IsFalse();
      await Assert.That(activeKeyId).IsEqualTo("k-b");
      await Assert.That(activeLen).IsEqualTo(64);

      var cloneClock = new DeterministicTestClock(BaseTime);
      using var clone = provider.Clone(cloneClock);

      var buf = new byte[64];
      var exportA = clone.TryExportKey("k-a".AsSpan(), buf, out var lenA);
      await Assert.That(exportA.Failed).IsFalse();
      await Assert.That(lenA).IsEqualTo(32);

      var smallBuf = new byte[16];
      var tooSmall = clone.TryExportKey("k-a".AsSpan(), smallBuf, out _);
      await Assert.That(tooSmall.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      cloneClock.Advance(TimeSpan.FromMinutes(10));
      var expired = clone.TryExportKey("k-a".AsSpan(), buf, out _);
      await Assert.That(expired.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      clone.RevokeKey("k-b");
      var revoked = clone.TryExportKey("k-b".AsSpan(), buf, out _);
      await Assert.That(revoked.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);

      var missing = clone.TryExportKey("does-not-exist".AsSpan(), buf, out _);
      await Assert.That(missing.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      clone.Dispose();
      var afterDispose = clone.TryExportKey("k-b".AsSpan(), buf, out _);
      await Assert.That(afterDispose.Error.Code).IsEqualTo(TokenErrorCode.Disposed);

      var origStillWorks = provider.TryExportKey("k-b".AsSpan(), buf, out var lenB);
      await Assert.That(origStillWorks.Failed).IsFalse();
      await Assert.That(lenB).IsEqualTo(64);
   }

   [Test]
   [Arguments(AsymmetricKeyAlgorithm.EcdsaP256)]
   [Arguments(AsymmetricKeyAlgorithm.EcdsaP384)]
   [Arguments(AsymmetricKeyAlgorithm.EcdsaP521)]
   [Arguments(AsymmetricKeyAlgorithm.Rsa2048)]
   [Arguments(AsymmetricKeyAlgorithm.Ed25519)]
   [Arguments(AsymmetricKeyAlgorithm.MLDsa44)]
   public async Task InMemoryAsymmetricKeyProviderLifecycleRevocationExpiryAndJwksExportWork(AsymmetricKeyAlgorithm algorithm)
   {
      if (algorithm == AsymmetricKeyAlgorithm.MLDsa44 && !MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(BaseTime);
      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock);

      provider.GenerateKey("key-1", algorithm, makeActive: true, lifetime: TimeSpan.FromMinutes(10));
      provider.GenerateKey("key-2", algorithm, makeActive: false);

      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(2);

      var jwt = new JwtTokenService(asymmetricKeyProvider: provider, timeProvider: clock);
      var jwks = jwt.ExportJwksJson();
      await Assert.That(jwks.Contains("key-1", StringComparison.Ordinal)).IsTrue();
      await Assert.That(jwks.Contains("key-2", StringComparison.Ordinal)).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(10));
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(1);
      var jwksAfterExpiry = jwt.ExportJwksJson();
      await Assert.That(jwksAfterExpiry.Contains("key-1", StringComparison.Ordinal)).IsFalse();
      await Assert.That(jwksAfterExpiry.Contains("key-2", StringComparison.Ordinal)).IsTrue();

      provider.RevokeKey("key-2");
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(0);
   }

   [Test]
   [Arguments("{}")]
   [Arguments("{\"keys\":[]}")]
   [Arguments("{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"enc\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}")]
   [Arguments("{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RSA-OAEP-256\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}")]
   public async Task InMemoryAsymmetricKeyProviderJwksImportSkipsOrRejectsNonSigningKeys(string jwksJson)
   {
      using var provider = new InMemoryAsymmetricTokenKeyProvider(new DeterministicTestClock(BaseTime));

      var imported = provider.ImportJwksJson(jwksJson.AsSpan());
      await Assert.That(imported.Failed || imported.Success == 0).IsTrue();
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(0);
   }

   [Test]
   [Arguments(64, true)]
   [Arguments(64, false)]
   [Arguments(128, true)]
   public async Task InMemoryTokenRevocationProviderEnforcesTickExpiryAndFailClosedWatermark(int maxEntries, bool failClosed)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var store = new InMemoryTokenRevocationProvider(
         clock,
         maxEntries: maxEntries,
         pruneThreshold: 1024,
         failClosedOnActiveEviction: failClosed,
         clockSkewGrace: TimeSpan.Zero);

      store.Revoke("tok-short", BaseTime.AddMinutes(5));
      await Assert.That(store.IsRevoked("tok-short".AsSpan())).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
      await Assert.That(store.IsRevoked("tok-short".AsSpan())).IsTrue();

      clock.Advance(TimeSpan.FromTicks(1));
      await Assert.That(store.IsRevoked("tok-short".AsSpan())).IsFalse();

      var now = clock.GetUtcNow();

      for (var i = 0; i < maxEntries + 5; i++)
      {
         store.Revoke(string.Create(CultureInfo.InvariantCulture, $"tok-{i}"), now.AddMinutes(30));
      }

      await Assert.That(store.EvictedActiveCount).IsGreaterThan(0L);

      if (failClosed)
      {
         await Assert.That(store.ActiveEvictionWatermarkUtc).IsNotNull();
         await Assert.That(store.IsRevoked("completely-unknown-token".AsSpan())).IsTrue();

         clock.Advance(TimeSpan.FromMinutes(30));
         await Assert.That(store.IsRevoked("completely-unknown-token".AsSpan())).IsFalse();
      }
      else
      {
         await Assert.That(store.IsRevoked("completely-unknown-token".AsSpan())).IsFalse();
      }
   }

   [Test]
   [Arguments(1)]
   [Arguments(2)]
   [Arguments(5)]
   public async Task InMemoryOneTimeTokenConsumptionStoreEnforcesMaxUsesExpiryAndWatermark(int maxUses)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var store = new InMemoryOneTimeTokenConsumptionStore(clock, maxEntries: 64, failClosedOnActiveEviction: true);
      var exp = BaseTime.AddMinutes(10);

      for (var i = 0; i < maxUses; i++)
      {
         await Assert.That(store.IsExhausted("multi-1", maxUses)).IsFalse();
         await Assert.That(store.TryConsume("multi-1", maxUses, exp)).IsTrue();
      }

      await Assert.That(store.IsExhausted("multi-1", maxUses)).IsTrue();
      await Assert.That(store.TryConsume("multi-1", maxUses, exp)).IsFalse();

      await Assert.That(store.TryConsume("", 1, exp)).IsFalse();
      await Assert.That(store.TryConsume("x", 0, exp)).IsFalse();
      await Assert.That(store.TryConsume("x", 1, BaseTime)).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(10));
      await Assert.That(store.IsExhausted("multi-1", maxUses)).IsFalse();
      await Assert.That(store.TryConsume("multi-1", maxUses, clock.GetUtcNow().AddMinutes(5))).IsTrue();
   }

   [Test]
   [Arguments(1, 5)]
   [Arguments(3, 15)]
   [Arguments(5, 30)]
   public async Task InMemoryMfaReplayStoreEnforcesMonotonicTimeStepsAndLockoutWindows(int maxFailures, int lockoutMinutes)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var store = new InMemoryMfaReplayStore(clock);

      var exp = BaseTime.AddMinutes(2);
      await Assert.That(store.TryConsumeTimeStep("u1", 100L, exp)).IsTrue();
      await Assert.That(store.TryConsumeTimeStep("u1", 100L, exp)).IsFalse();
      await Assert.That(store.TryConsumeTimeStep("u1", 99L, exp)).IsFalse();
      await Assert.That(store.TryConsumeTimeStep("u1", 101L, exp)).IsTrue();

      for (var i = 1; i < maxFailures; i++)
      {
         var locked = store.RecordFailure("u2", maxFailures, TimeSpan.FromMinutes(lockoutMinutes), clock.GetUtcNow());
         await Assert.That(locked).IsFalse();
         await Assert.That(store.IsLockedOut("u2", clock.GetUtcNow(), out _)).IsFalse();
      }

      var triggered = store.RecordFailure("u2", maxFailures, TimeSpan.FromMinutes(lockoutMinutes), clock.GetUtcNow());
      await Assert.That(triggered).IsTrue();
      await Assert.That(store.IsLockedOut("u2", clock.GetUtcNow(), out _)).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(lockoutMinutes) - TimeSpan.FromTicks(1));
      await Assert.That(store.IsLockedOut("u2", clock.GetUtcNow(), out _)).IsTrue();

      clock.Advance(TimeSpan.FromTicks(1));
      await Assert.That(store.IsLockedOut("u2", clock.GetUtcNow(), out _)).IsFalse();
   }

   private static string BuildValidApiKey(string prefix, string envSegment, string publicId, string secret)
   {
      var body = $"{prefix}_{envSegment}_{publicId}_{secret}";
      var crc = Crc32Checksum.ComputeAscii(body.AsSpan());
      Span<char> crcChars = stackalloc char[6];
      Base62Codec.EncodeUInt32Fixed6(crc, crcChars);
      return $"{body}{crcChars}";
   }
}
