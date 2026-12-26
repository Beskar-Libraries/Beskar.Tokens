using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Stores;

namespace Beskar.Tokens.Tests.Fixtures;

public sealed class InterceptingApiKeyStore : IApiKeyStore
{
   private readonly InMemoryApiKeyStore _inner = new();

   public Func<ApiKeyRecord, ValueTask>? OnBeforeStoreAsync { get; set; }

   public Func<ApiKeyRecord, ValueTask<VoidResult<TokenError>?>>? OnBeforeUpdateAsync { get; set; }

   public Func<string, ValueTask<ApiKeyRecord?>>? OnFindByPublicIdAsync { get; set; }

   public ValueTask<VoidResult<TokenError>> StoreAsync(ApiKeyRecord record, CancellationToken ct = default)
      => StoreCoreAsync(record, ct);

   private async ValueTask<VoidResult<TokenError>> StoreCoreAsync(ApiKeyRecord record, CancellationToken ct)
   {
      if (OnBeforeStoreAsync is not null)
      {
         await OnBeforeStoreAsync(record).ConfigureAwait(false);
      }

      return await _inner.StoreAsync(record, ct).ConfigureAwait(false);
   }

   public ValueTask<ApiKeyRecord?> FindByPublicIdAsync(string publicId, CancellationToken ct = default)
      => OnFindByPublicIdAsync is not null
         ? OnFindByPublicIdAsync(publicId)
         : _inner.FindByPublicIdAsync(publicId, ct);

   public ValueTask<VoidResult<TokenError>> UpdateAsync(ApiKeyRecord record, CancellationToken ct = default)
      => UpdateCoreAsync(record, ct);

   public ValueTask<VoidResult<TokenError>> TryTransitionStatusAsync(
      string publicId,
      ApiKeyStatus expectedStatus,
      ApiKeyStatus newStatus,
      DateTimeOffset? newExpiresAtUtc,
      DateTimeOffset? revokedAtUtc,
      CancellationToken ct = default)
      => TryTransitionStatusCoreAsync(publicId, expectedStatus, newStatus, newExpiresAtUtc, revokedAtUtc, ct);

   private async ValueTask<VoidResult<TokenError>> TryTransitionStatusCoreAsync(
      string publicId,
      ApiKeyStatus expectedStatus,
      ApiKeyStatus newStatus,
      DateTimeOffset? newExpiresAtUtc,
      DateTimeOffset? revokedAtUtc,
      CancellationToken ct)
   {
      if (OnBeforeUpdateAsync is not null)
      {
         var existing = await _inner.FindByPublicIdAsync(publicId, ct).ConfigureAwait(false);

         if (existing is not null)
         {
            var projected = existing with
            {
               Status = newStatus,
               ExpiresAtUtc = newExpiresAtUtc,
               RevokedAtUtc = revokedAtUtc ?? existing.RevokedAtUtc
            };
            var intercept = await OnBeforeUpdateAsync(projected).ConfigureAwait(false);

            if (intercept.HasValue)
            {
               return intercept.Value;
            }
         }
      }

      return await _inner.TryTransitionStatusAsync(publicId, expectedStatus, newStatus, newExpiresAtUtc, revokedAtUtc, ct).ConfigureAwait(false);
   }

   private async ValueTask<VoidResult<TokenError>> UpdateCoreAsync(ApiKeyRecord record, CancellationToken ct)
   {
      if (OnBeforeUpdateAsync is not null)
      {
         var intercept = await OnBeforeUpdateAsync(record).ConfigureAwait(false);

         if (intercept.HasValue)
         {
            return intercept.Value;
         }
      }

      return await _inner.UpdateAsync(record, ct).ConfigureAwait(false);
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

   public ValueTask<ApiKeyRecord?> FindDirectAsync(string publicId)
      => _inner.FindByPublicIdAsync(publicId);
}
