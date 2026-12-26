using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Stores;

/// <summary>
/// Thread-safe, capacity-bounded in-memory <see cref="IApiKeyStore"/> with defensive record cloning.
/// </summary>
public sealed class InMemoryApiKeyStore : IApiKeyStore
{
   private readonly Lock _gate = new();
   private readonly Dictionary<string, ApiKeyRecord> _records = new(StringComparer.Ordinal);
   private readonly int _maxRecords;

   /// <summary>Initializes a new <see cref="InMemoryApiKeyStore"/>.</summary>
   public InMemoryApiKeyStore(int maxRecords = 100_000)
   {
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxRecords);
      _maxRecords = maxRecords;
   }

   /// <summary>Gets the number of stored API key records.</summary>
   public int Count
   {
      get
      {
         lock (_gate)
         {
            return _records.Count;
         }
      }
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<TokenError>> StoreAsync(ApiKeyRecord record, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ArgumentNullException.ThrowIfNull(record);

      lock (_gate)
      {
         if (_records.ContainsKey(record.PublicId))
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(
               TokenError.Create(TokenErrorCode.StorageError, $"API key '{record.PublicId}' already exists.")));
         }

         if (_records.Count >= _maxRecords)
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(
               TokenError.Create(TokenErrorCode.StorageError, "API key store has reached its maximum capacity.")));
         }

         _records[record.PublicId] = CloneRecord(record);
         return ValueTask.FromResult(new VoidResult<TokenError>());
      }
   }

   /// <inheritdoc />
   public ValueTask<ApiKeyRecord?> FindByPublicIdAsync(string publicId, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrEmpty(publicId))
      {
         return ValueTask.FromResult<ApiKeyRecord?>(null);
      }

      lock (_gate)
      {
         if (!_records.TryGetValue(publicId, out var record))
         {
            return ValueTask.FromResult<ApiKeyRecord?>(null);
         }

         return ValueTask.FromResult<ApiKeyRecord?>(CloneRecord(record));
      }
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<TokenError>> UpdateAsync(ApiKeyRecord record, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ArgumentNullException.ThrowIfNull(record);

      lock (_gate)
      {
         if (!_records.TryGetValue(record.PublicId, out var existing))
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(TokenError.KeyNotFound(record.PublicId)));
         }

         if ((existing.Status == ApiKeyStatus.Revoked || existing.RevokedAtUtc.HasValue)
            && record.Status != ApiKeyStatus.Revoked)
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(
               TokenError.Revoked("Cannot transition a revoked API key back to a non-revoked status.")));
         }

         var mergedLastUsed = existing.LastUsedAtUtc.HasValue
            && (!record.LastUsedAtUtc.HasValue || existing.LastUsedAtUtc.Value > record.LastUsedAtUtc.Value)
            ? existing.LastUsedAtUtc
            : record.LastUsedAtUtc;

         var cloned = CloneRecord(record) with
         {
            LastUsedAtUtc = mergedLastUsed,
            RevokedAtUtc = existing.RevokedAtUtc ?? record.RevokedAtUtc
         };

         _records[record.PublicId] = cloned;
         return ValueTask.FromResult(new VoidResult<TokenError>());
      }
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<TokenError>> TryTransitionStatusAsync(
      string publicId,
      ApiKeyStatus expectedStatus,
      ApiKeyStatus newStatus,
      DateTimeOffset? newExpiresAtUtc,
      DateTimeOffset? revokedAtUtc,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrEmpty(publicId))
      {
         return ValueTask.FromResult(new VoidResult<TokenError>(TokenError.InvalidArgument("PublicId must not be empty.")));
      }

      lock (_gate)
      {
         if (!_records.TryGetValue(publicId, out var existing))
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(TokenError.KeyNotFound(publicId)));
         }

         if (existing.Status == ApiKeyStatus.Revoked || existing.RevokedAtUtc.HasValue)
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(
               TokenError.Revoked("Cannot transition a revoked API key.")));
         }

         if (existing.Status != expectedStatus)
         {
            return ValueTask.FromResult(new VoidResult<TokenError>(
               TokenError.InvalidArgument("API key status does not match the expected state for this transition.")));
         }

         _records[publicId] = existing with
         {
            Status = newStatus,
            ExpiresAtUtc = newExpiresAtUtc,
            RevokedAtUtc = revokedAtUtc ?? existing.RevokedAtUtc
         };

         return ValueTask.FromResult(new VoidResult<TokenError>());
      }
   }

   /// <inheritdoc />
   public ValueTask<bool> TouchLastUsedAsync(string publicId, DateTimeOffset lastUsedAtUtc, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrEmpty(publicId))
      {
         return ValueTask.FromResult(false);
      }

      lock (_gate)
      {
         if (!_records.TryGetValue(publicId, out var existing))
         {
            return ValueTask.FromResult(false);
         }

         if (existing.Status is not (ApiKeyStatus.Active or ApiKeyStatus.Rotating) || existing.RevokedAtUtc.HasValue)
         {
            return ValueTask.FromResult(false);
         }

         if (!existing.LastUsedAtUtc.HasValue || lastUsedAtUtc > existing.LastUsedAtUtc.Value)
         {
            _records[publicId] = existing with { LastUsedAtUtc = lastUsedAtUtc };
         }

         return ValueTask.FromResult(true);
      }
   }

   /// <inheritdoc />
   public ValueTask<bool> UpdateSecretHashAsync(
      string publicId,
      string expectedPepperKeyId,
      byte[] newSalt,
      byte[] newSecretHash,
      string newPepperKeyId,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrEmpty(publicId)
         || string.IsNullOrEmpty(expectedPepperKeyId)
         || string.IsNullOrEmpty(newPepperKeyId)
         || newSalt is null
         || newSecretHash is null)
      {
         return ValueTask.FromResult(false);
      }

      lock (_gate)
      {
         if (!_records.TryGetValue(publicId, out var existing))
         {
            return ValueTask.FromResult(false);
         }

         if (existing.Status is not (ApiKeyStatus.Active or ApiKeyStatus.Rotating) || existing.RevokedAtUtc.HasValue)
         {
            return ValueTask.FromResult(false);
         }

         if (!string.Equals(existing.PepperKeyId, expectedPepperKeyId, StringComparison.Ordinal))
         {
            return ValueTask.FromResult(false);
         }

         _records[publicId] = existing with
         {
            Salt = [.. newSalt],
            SecretHash = [.. newSecretHash],
            PepperKeyId = newPepperKeyId
         };

         return ValueTask.FromResult(true);
      }
   }

   /// <inheritdoc />
   public ValueTask<IReadOnlyList<ApiKeyRecord>> ListByOwnerAsync(
      string ownerId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrEmpty(ownerId))
      {
         return ValueTask.FromResult<IReadOnlyList<ApiKeyRecord>>([]);
      }

      lock (_gate)
      {
         var results = new List<ApiKeyRecord>();

         foreach (var record in _records.Values)
         {
            if (!string.Equals(record.OwnerId, ownerId, StringComparison.Ordinal))
            {
               continue;
            }

            if (tenantId is not null && !string.Equals(record.TenantId, tenantId, StringComparison.Ordinal))
            {
               continue;
            }

            results.Add(CloneRecord(record));
         }

         return ValueTask.FromResult<IReadOnlyList<ApiKeyRecord>>(results);
      }
   }

   private static ApiKeyRecord CloneRecord(ApiKeyRecord source)
      => source with
      {
         SecretHash = [.. source.SecretHash],
         Salt = [.. source.Salt],
         Scopes = [.. source.Scopes],
         AllowedCidrs = [.. source.AllowedCidrs],
         AllowedOrigins = [.. source.AllowedOrigins],
         Metadata = [.. source.Metadata]
      };
}
