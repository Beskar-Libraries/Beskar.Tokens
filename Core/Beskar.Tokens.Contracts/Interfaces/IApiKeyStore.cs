using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Persistence abstraction for storage-safe hashed API key records indexed by non-secret <see cref="ApiKeyRecord.PublicId"/>.
/// </summary>
public interface IApiKeyStore
{
   /// <summary>Persists a newly created API key record.</summary>
   public ValueTask<VoidResult<TokenError>> StoreAsync(ApiKeyRecord record, CancellationToken ct = default);

   /// <summary>Finds an API key record by its non-secret public identifier.</summary>
   public ValueTask<ApiKeyRecord?> FindByPublicIdAsync(string publicId, CancellationToken ct = default);

   /// <summary>Replaces an existing API key record (used for rotation grace expiry and revocation).</summary>
   public ValueTask<VoidResult<TokenError>> UpdateAsync(ApiKeyRecord record, CancellationToken ct = default);

   /// <summary>
   /// Atomically transitions an API key from <paramref name="expectedStatus"/> to <paramref name="newStatus"/>
   /// without overwriting concurrent hash/pepper or <see cref="ApiKeyRecord.LastUsedAtUtc"/> updates.
   /// </summary>
   public async ValueTask<VoidResult<TokenError>> TryTransitionStatusAsync(
      string publicId,
      ApiKeyStatus expectedStatus,
      ApiKeyStatus newStatus,
      DateTimeOffset? newExpiresAtUtc,
      DateTimeOffset? revokedAtUtc,
      CancellationToken ct = default)
   {
      var existing = await FindByPublicIdAsync(publicId, ct).ConfigureAwait(false);

      if (existing is null)
      {
         return new(TokenError.KeyNotFound(publicId));
      }

      if (existing.Status == ApiKeyStatus.Revoked || existing.RevokedAtUtc.HasValue)
      {
         return new(TokenError.Revoked("Cannot transition a revoked API key."));
      }

      if (existing.Status != expectedStatus)
      {
         return new(TokenError.InvalidArgument("API key status does not match the expected state for this transition."));
      }

      var updated = existing with
      {
         Status = newStatus,
         ExpiresAtUtc = newExpiresAtUtc,
         RevokedAtUtc = revokedAtUtc ?? existing.RevokedAtUtc
      };

      return await UpdateAsync(updated, ct).ConfigureAwait(false);
   }

   /// <summary>
   /// Atomically advances <see cref="ApiKeyRecord.LastUsedAtUtc"/> without overwriting concurrent status or expiry transitions.
   /// Returns <see langword="false"/> if the key does not exist or has been revoked.
   /// </summary>
   public ValueTask<bool> TouchLastUsedAsync(string publicId, DateTimeOffset lastUsedAtUtc, CancellationToken ct = default);

   /// <summary>
   /// Atomically upgrades a non-revoked API key's salt, secret hash, and pepper key identifier during transparent pepper rotation
   /// only if its persisted <see cref="ApiKeyRecord.PepperKeyId"/> still matches <paramref name="expectedPepperKeyId"/>.
   /// </summary>
   public ValueTask<bool> UpdateSecretHashAsync(
      string publicId,
      string expectedPepperKeyId,
      byte[] newSalt,
      byte[] newSecretHash,
      string newPepperKeyId,
      CancellationToken ct = default);

   /// <summary>Lists all API key records belonging to <paramref name="ownerId"/> (optionally filtered by <paramref name="tenantId"/>).</summary>
   public ValueTask<IReadOnlyList<ApiKeyRecord>> ListByOwnerAsync(
      string ownerId,
      string? tenantId = null,
      CancellationToken ct = default);
}
