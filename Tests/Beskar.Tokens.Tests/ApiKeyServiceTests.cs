using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class ApiKeyServiceTests
{
   [Test]
   public async Task ApiKeyLifecycleCrc32ChecksumConstantTimeHashPepperRotationGraceRotationCidrAndRevocationWork()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var pepperRing = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pepper", clock);
      var store = new InMemoryApiKeyStore();
      var revocation = new InMemoryTokenRevocationProvider(clock);
      var throwingSink = new ThrowingTokenAuditSink();
      var service = new ApiKeyService(store, pepperRing, revocation, throwingSink, clock);

      var created = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-orders",
         TenantId = "tenant-1",
         Name = "Primary Key",
         Environment = ApiKeyEnvironment.Live,
         Scopes = ["orders:read", "orders:write"],
         AllowedCidrs = ["10.0.0.0/8", "2001:db8::/32"],
         AllowedOrigins = ["https://app.beskar.dev"],
         ExpiresAtUtc = clock.GetUtcNow().AddDays(30)
      });

      await Assert.That(created.Failed).IsFalse();
      var plaintext = created.Success.PlaintextKey;
      var record = created.Success.Record;

      await Assert.That(plaintext.StartsWith("bsk_live_", StringComparison.Ordinal)).IsTrue();
      var parsedOk = ApiKeyParser.TryParse(plaintext.AsSpan(), out var parsed, out var parseCode);
      var parsedPublicId = parsedOk ? new string(parsed.PublicId) : string.Empty;
      await Assert.That(parsedOk).IsTrue();
      await Assert.That(parseCode).IsEqualTo(TokenErrorCode.None);
      await Assert.That(parsedPublicId).IsEqualTo(record.PublicId);

      var corrupted = plaintext[..^1] + (plaintext[^1] == '0' ? '1' : '0');
      await Assert.That(ApiKeyParser.TryParse(corrupted.AsSpan(), out _, out var crcErr)).IsFalse();
      await Assert.That(crcErr).IsEqualTo(TokenErrorCode.ChecksumMismatch);

      var envMismatch = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         ExpectedEnvironment = ApiKeyEnvironment.Test,
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(envMismatch.Error.Code).IsEqualTo(TokenErrorCode.PrefixMismatch);

      var badIp = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "192.168.1.5",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(badIp.Error.Code).IsEqualTo(TokenErrorCode.OriginNotAllowed);

      var badOrigin = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://evil.example"
      });
      await Assert.That(badOrigin.Error.Code).IsEqualTo(TokenErrorCode.OriginNotAllowed);

      var missingScope = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev",
         RequiredScopes = ["orders:delete"]
      });
      await Assert.That(missingScope.Error.Code).IsEqualTo(TokenErrorCode.ScopeInsufficient);

      var validIpv4Mapped = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "::ffff:10.9.8.7",
         Origin = "https://app.beskar.dev",
         RequiredScopes = ["orders:write"]
      });
      await Assert.That(validIpv4Mapped.Failed).IsFalse();
      await Assert.That(validIpv4Mapped.Success.IsInRotationGracePeriod).IsFalse();

      var validIpv6 = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "2001:db8:abcd::1",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(validIpv6.Failed).IsFalse();

      pepperRing.RotateRandom(32, "pepper");
      var validAfterPepperRotate = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(validAfterPepperRotate.Failed).IsFalse();

      var rotated = await service.RotateAsync(record.PublicId, TimeSpan.FromMinutes(30));
      await Assert.That(rotated.Failed).IsFalse();
      await Assert.That(rotated.Success.Record.ParentPublicId).IsEqualTo(record.PublicId);

      var oldInGrace = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(oldInGrace.Failed).IsFalse();
      await Assert.That(oldInGrace.Success.IsInRotationGracePeriod).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(31));
      var oldExpired = await service.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(oldExpired.Error.Code).IsEqualTo(TokenErrorCode.Expired);

      var newStillValid = await service.ValidateAsync(rotated.Success.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(newStillValid.Failed).IsFalse();

      var revokedCount = await service.RevokeAllForOwnerAsync("svc-orders", "tenant-1");
      await Assert.That(revokedCount.Failed).IsFalse();
      await Assert.That(revokedCount.Success).IsEqualTo(2);

      var afterRevoke = await service.ValidateAsync(rotated.Success.PlaintextKey.AsMemory(), new ApiKeyValidationRequest
      {
         RemoteIpAddress = "10.1.2.3",
         Origin = "https://app.beskar.dev"
      });
      await Assert.That(afterRevoke.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That(throwingSink.Count).IsGreaterThan(0);
   }
}
