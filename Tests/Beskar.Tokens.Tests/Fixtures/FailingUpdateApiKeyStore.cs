using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Stores;

namespace Beskar.Tokens.Tests.Fixtures;

public sealed class FailingUpdateApiKeyStore : IApiKeyStore
{
   private readonly InMemoryApiKeyStore _inner = new();
   private readonly TokenError _updateError;

   public FailingUpdateApiKeyStore(TokenError updateError)
   {
      _updateError = updateError;
   }

   public bool FailNextUpdate { get; set; }

   public int Count => _inner.Count;

   public ValueTask<VoidResult<TokenError>> StoreAsync(ApiKeyRecord record, CancellationToken ct = default)
      => _inner.StoreAsync(record, ct);

   public ValueTask<ApiKeyRecord?> FindByPublicIdAsync(string publicId, CancellationToken ct = default)
      => _inner.FindByPublicIdAsync(publicId, ct);

   public ValueTask<VoidResult<TokenError>> UpdateAsync(ApiKeyRecord record, CancellationToken ct = default)
   {
      if (FailNextUpdate)
      {
         FailNextUpdate = false;
         return ValueTask.FromResult(new VoidResult<TokenError>(_updateError));
      }

      return _inner.UpdateAsync(record, ct);
   }

   public ValueTask<VoidResult<TokenError>> TryTransitionStatusAsync(
      string publicId,
      ApiKeyStatus expectedStatus,
      ApiKeyStatus newStatus,
      DateTimeOffset? newExpiresAtUtc,
      DateTimeOffset? revokedAtUtc,
      CancellationToken ct = default)
   {
      if (FailNextUpdate)
      {
         FailNextUpdate = false;
         return ValueTask.FromResult(new VoidResult<TokenError>(_updateError));
      }

      return _inner.TryTransitionStatusAsync(publicId, expectedStatus, newStatus, newExpiresAtUtc, revokedAtUtc, ct);
   }

   public ValueTask<bool> TouchLastUsedAsync(string publicId, DateTimeOffset lastUsedAtUtc, CancellationToken ct = default)
      => _inner.TouchLastUsedAsync(publicId, lastUsedAtUtc, ct);

   public ValueTask<bool> UpdateSecretHashAsync(
      string publicId,
      string expectedPepperKeyId,
      byte[] newSalt,
      byte[] newSecretHash,
      string newPepperKeyId,
      CancellationToken ct = default)
      => _inner.UpdateSecretHashAsync(publicId, expectedPepperKeyId, newSalt, newSecretHash, newPepperKeyId, ct);

   public ValueTask<IReadOnlyList<ApiKeyRecord>> ListByOwnerAsync(
      string ownerId,
      string? tenantId = null,
      CancellationToken ct = default)
      => _inner.ListByOwnerAsync(ownerId, tenantId, ct);
}
