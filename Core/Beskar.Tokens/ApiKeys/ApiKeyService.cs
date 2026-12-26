using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Diagnostics;

namespace Beskar.Tokens.ApiKeys;

/// <summary>
/// Prefixed API key lifecycle service (<c>bsk_live_...</c>) providing zero-allocation CRC-32 syntax rejection,
/// peppered constant-time HMAC-SHA256 hash verification, grace-window rotation, CIDR/origin/scope enforcement,
/// revocation integration, and shielded security auditing.
/// </summary>
public sealed class ApiKeyService : IApiKeyService
{
   private const int SaltLength = 16;
   private const int HashLength = 32;
   private const int MaxPepperKeyBytes = 128;

   private static readonly byte[] DummyTimingSalt = "BSK_DUMMY_SALT_1"u8.ToArray();

   private readonly IApiKeyStore _store;
   private readonly ISymmetricTokenKeyProvider _pepperKeyProvider;
   private readonly ITokenRevocationProvider? _revocationProvider;
   private readonly ITokenAuditSink _auditSink;
   private readonly TimeProvider _timeProvider;
   private readonly ApiKeyOptions _options;

   /// <summary>Initializes a new <see cref="ApiKeyService"/>.</summary>
   public ApiKeyService(
      IApiKeyStore store,
      ISymmetricTokenKeyProvider pepperKeyProvider,
      ITokenRevocationProvider? revocationProvider = null,
      ITokenAuditSink? auditSink = null,
      TimeProvider? timeProvider = null,
      ApiKeyOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(store);
      ArgumentNullException.ThrowIfNull(pepperKeyProvider);

      _store = store;
      _pepperKeyProvider = pepperKeyProvider;
      _revocationProvider = revocationProvider;
      _auditSink = auditSink ?? NullTokenAuditSink.Instance;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _options = options ?? new ApiKeyOptions();

      if (!ApiKeyParser.IsValidLabel(_options.DefaultPrefix.AsSpan()))
      {
         throw new ArgumentException("DefaultPrefix must contain only lowercase ASCII letters, digits, or hyphens.", nameof(options));
      }

      if (_options.PublicIdLength is < 8 or > 48)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "PublicIdLength must be between 8 and 48.");
      }

      if (_options.SecretLength is < ApiKeyParser.MinSecretLength or > 96)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "SecretLength must be between 16 and 96.");
      }

      if (_options.DefaultRevocationLifetime <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "DefaultRevocationLifetime must be positive.");
      }

      if (_options.LastUsedUpdateInterval < TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "LastUsedUpdateInterval cannot be negative.");
      }

      var minRequiredKeyLength = _options.DefaultPrefix.Length + 1 + 4 + 1 + _options.PublicIdLength + 1 + _options.SecretLength + ApiKeyParser.ChecksumLength;

      if (_options.MaxKeyLength < minRequiredKeyLength)
      {
         throw new ArgumentOutOfRangeException(nameof(options), $"MaxKeyLength must be at least {minRequiredKeyLength}.");
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<IssuedApiKey, TokenError>> CreateAsync(
      ApiKeyCreateRequest request,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(request);

      if (string.IsNullOrWhiteSpace(request.OwnerId) || ContainsControlChars(request.OwnerId.AsSpan()))
      {
         return new(TokenError.InvalidArgument("OwnerId must not be empty or contain control characters."));
      }

      if (!string.IsNullOrEmpty(request.TenantId) && ContainsControlChars(request.TenantId.AsSpan()))
      {
         return new(TokenError.InvalidArgument("TenantId cannot contain control characters."));
      }

      if (!string.IsNullOrEmpty(request.Name) && ContainsControlChars(request.Name.AsSpan()))
      {
         return new(TokenError.InvalidArgument("Name cannot contain control characters."));
      }

      var prefix = string.IsNullOrWhiteSpace(request.Prefix)
         ? _options.DefaultPrefix
         : request.Prefix.Trim().ToLowerInvariant();

      if (!ApiKeyParser.IsValidLabel(prefix.AsSpan()))
      {
         return new(TokenError.InvalidArgument("API key prefix must contain only lowercase ASCII letters, digits, or hyphens."));
      }

      string envSegment;

      try
      {
         envSegment = ApiKeyParser.ResolveEnvironmentSegment(request.Environment, request.CustomEnvironmentLabel);
      }
      catch (ArgumentException ex)
      {
         return new(TokenError.InvalidArgument(ex.Message));
      }

      var now = _timeProvider.GetUtcNow();

      if (request.ExpiresAtUtc.HasValue && request.ExpiresAtUtc.Value <= now)
      {
         return new(TokenError.InvalidArgument("ExpiresAtUtc must be in the future."));
      }

      var scopes = request.Scopes ?? [];
      var allowedCidrs = request.AllowedCidrs ?? [];
      var allowedOrigins = request.AllowedOrigins ?? [];
      var metadata = request.Metadata ?? [];

      for (var i = 0; i < scopes.Length; i++)
      {
         if (string.IsNullOrWhiteSpace(scopes[i]) || ContainsWhitespaceOrControlChars(scopes[i].AsSpan()))
         {
            return new(TokenError.InvalidArgument("API key Scopes entries must be non-empty and cannot contain whitespace or control characters."));
         }
      }

      for (var i = 0; i < allowedCidrs.Length; i++)
      {
         if (string.IsNullOrWhiteSpace(allowedCidrs[i]) || !CidrMatcher.IsValidRule(allowedCidrs[i].AsSpan().Trim()))
         {
            return new(TokenError.InvalidArgument("One or more AllowedCidrs entries are not valid IP or CIDR rules."));
         }
      }

      for (var i = 0; i < allowedOrigins.Length; i++)
      {
         if (string.IsNullOrWhiteSpace(allowedOrigins[i]) || ContainsControlChars(allowedOrigins[i].AsSpan()))
         {
            return new(TokenError.InvalidArgument("AllowedOrigins entries must be non-empty and cannot contain control characters."));
         }
      }

      return await MintAndStoreAsync(
         request.OwnerId,
         request.TenantId,
         request.Name ?? string.Empty,
         prefix,
         envSegment,
         request.Environment,
         scopes,
         request.PermissionMask,
         request.ExpiresAtUtc,
         allowedCidrs,
         allowedOrigins,
         metadata,
         parentPublicId: null,
         now,
         ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<ApiKeyValidationResult, TokenError>> ValidateAsync(
      ReadOnlyMemory<char> plaintextKey,
      ApiKeyValidationRequest? request = null,
      CancellationToken ct = default)
   {
      var now = _timeProvider.GetUtcNow();

      if (!TryParseKeyMetadata(plaintextKey.Span, request, out var publicId, out var prefixStr, out var envStr, out var secretOffset, out var secretLength, out var parseError))
      {
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, null, null, null, null, succeeded: false, parseError.Code, parseError.Message);
         return new(parseError);
      }

      var record = await _store.FindByPublicIdAsync(publicId, ct).ConfigureAwait(false);

      if (record is null)
      {
         EqualizeUnknownKeyTiming(prefixStr.AsSpan(), envStr.AsSpan(), publicId.AsSpan(), plaintextKey.Span.Slice(secretOffset, secretLength));
         var err = TokenError.InvalidSignature("API key verification failed.");
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, null, null, publicId, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var hashCheck = VerifySecretConstantTime(record, plaintextKey.Span.Slice(secretOffset, secretLength));

      if (hashCheck.Failed)
      {
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, hashCheck.Error.Code, hashCheck.Error.Message);
         return new(hashCheck.Error);
      }

      if (!string.Equals(record.Prefix, prefixStr, StringComparison.Ordinal)
         || !string.Equals(record.EnvironmentSegment, envStr, StringComparison.Ordinal))
      {
         var err = TokenError.Create(TokenErrorCode.PrefixMismatch, "API key prefix or environment does not match persisted record.");
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (record.Status == ApiKeyStatus.Revoked
         || record.RevokedAtUtc.HasValue
         || (_revocationProvider is not null && _revocationProvider.IsRevoked(publicId.AsSpan())))
      {
         var err = TokenError.Revoked("API key has been revoked.");
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (record.Status == ApiKeyStatus.Expired || (record.ExpiresAtUtc.HasValue && record.ExpiresAtUtc.Value <= now))
      {
         var err = TokenError.Expired("API key has expired.");
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (record.Status is not (ApiKeyStatus.Active or ApiKeyStatus.Rotating))
      {
         var err = TokenError.Revoked("API key is not active.");
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (record.AllowedCidrs.Length > 0)
      {
         var remoteIp = request?.RemoteIpAddress;

         if (string.IsNullOrWhiteSpace(remoteIp) || !CidrMatcher.MatchesAny(remoteIp.AsSpan().Trim(), record.AllowedCidrs))
         {
            var err = TokenError.Create(TokenErrorCode.OriginNotAllowed, "Caller IP address is not allowed for this API key.");
            EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }
      }

      if (record.AllowedOrigins.Length > 0)
      {
         var origin = request?.Origin;

         if (string.IsNullOrWhiteSpace(origin) || !MatchesAnyOrigin(origin.AsSpan().Trim(), record.AllowedOrigins))
         {
            var err = TokenError.Create(TokenErrorCode.OriginNotAllowed, "Caller origin is not allowed for this API key.");
            EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }
      }

      if (request is { RequiredScopes.Length: > 0 }
         && !StrictJsonClaimsCodec.HasAllRequiredScopes(record.Scopes, request.RequiredScopes))
      {
         var err = TokenError.Create(TokenErrorCode.ScopeInsufficient, "API key does not hold all required scopes.");
         EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (_options.AutoRehashOnPepperRotation)
      {
         record = await TryRehashUnderActivePepperAsync(record, plaintextKey, secretOffset, secretLength, ct).ConfigureAwait(false);
      }

      var shouldUpdateLastUsed = (request?.UpdateLastUsed ?? true)
         && (!record.LastUsedAtUtc.HasValue || now - record.LastUsedAtUtc.Value >= _options.LastUsedUpdateInterval);

      if (shouldUpdateLastUsed)
      {
         var touched = await _store.TouchLastUsedAsync(record.PublicId, now, ct).ConfigureAwait(false);

         if (!touched)
         {
            var err = TokenError.Revoked("API key has been revoked.");
            EmitAudit(now, TokenAuditAction.ApiKeyValidationFailed, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         record = record with { LastUsedAtUtc = now };
      }

      TimeSpan? remaining = record.ExpiresAtUtc.HasValue ? record.ExpiresAtUtc.Value - now : null;
      EmitAudit(now, TokenAuditAction.ApiKeyValidated, record.OwnerId, record.TenantId, record.PublicId, record.PepperKeyId, succeeded: true);

      return new(new ApiKeyValidationResult(
         record,
         IsInRotationGracePeriod: record.Status == ApiKeyStatus.Rotating,
         RemainingLifetime: remaining));
   }

   /// <inheritdoc />
   public async ValueTask<Result<IssuedApiKey, TokenError>> RotateAsync(
      string publicId,
      TimeSpan gracePeriod,
      DateTimeOffset? newExpiresAtUtc = null,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(publicId))
      {
         return new(TokenError.InvalidArgument("PublicId must not be empty."));
      }

      if (gracePeriod < TimeSpan.Zero)
      {
         return new(TokenError.InvalidArgument("GracePeriod cannot be negative."));
      }

      var now = _timeProvider.GetUtcNow();

      if (gracePeriod > DateTimeOffset.MaxValue - now)
      {
         return new(TokenError.InvalidArgument("GracePeriod exceeds maximum representable timestamp."));
      }

      if (newExpiresAtUtc.HasValue && newExpiresAtUtc.Value <= now)
      {
         return new(TokenError.InvalidArgument("NewExpiresAtUtc must be in the future."));
      }

      var existing = await _store.FindByPublicIdAsync(publicId, ct).ConfigureAwait(false);

      if (existing is null)
      {
         return new(TokenError.KeyNotFound(publicId));
      }

      if (existing.Status == ApiKeyStatus.Revoked
         || existing.RevokedAtUtc.HasValue
         || (_revocationProvider is not null && _revocationProvider.IsRevoked(existing.PublicId.AsSpan())))
      {
         return new(TokenError.Revoked("Cannot rotate a revoked API key."));
      }

      if (existing.Status == ApiKeyStatus.Rotating)
      {
         return new(TokenError.InvalidArgument("API key is already in a rotation grace period and cannot be rotated again."));
      }

      if (existing.Status == ApiKeyStatus.Expired || (existing.ExpiresAtUtc.HasValue && existing.ExpiresAtUtc.Value <= now))
      {
         return new(TokenError.Expired("Cannot rotate an expired API key."));
      }

      if (existing.Status != ApiKeyStatus.Active)
      {
         return new(TokenError.InvalidArgument("Only active API keys can be rotated."));
      }

      var minted = await MintAndStoreAsync(
         existing.OwnerId,
         existing.TenantId,
         existing.Name,
         existing.Prefix,
         existing.EnvironmentSegment,
         existing.Environment,
         existing.Scopes,
         existing.PermissionMask,
         newExpiresAtUtc ?? existing.ExpiresAtUtc,
         existing.AllowedCidrs,
         existing.AllowedOrigins,
         existing.Metadata,
         parentPublicId: existing.PublicId,
         now,
         ct).ConfigureAwait(false);

      if (minted.Failed)
      {
         return minted;
      }

      ApiKeyStatus targetStatus;
      DateTimeOffset? targetExpiry;
      DateTimeOffset? targetRevokedAt;

      if (gracePeriod == TimeSpan.Zero)
      {
         targetStatus = ApiKeyStatus.Revoked;
         targetExpiry = existing.ExpiresAtUtc;
         targetRevokedAt = now;
      }
      else
      {
         var graceExpiry = gracePeriod > DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now.Add(gracePeriod);
         targetStatus = ApiKeyStatus.Rotating;
         targetExpiry = existing.ExpiresAtUtc.HasValue && existing.ExpiresAtUtc.Value < graceExpiry
            ? existing.ExpiresAtUtc.Value
            : graceExpiry;
         targetRevokedAt = null;
      }

      VoidResult<TokenError> updateResult;

      try
      {
         updateResult = await _store.TryTransitionStatusAsync(
            existing.PublicId,
            ApiKeyStatus.Active,
            targetStatus,
            targetExpiry,
            targetRevokedAt,
            ct).ConfigureAwait(false);
      }
      catch
      {
         await RollbackMintedKeyAsync(minted.Success.Record, now).ConfigureAwait(false);
         throw;
      }

      if (updateResult.Failed)
      {
         await RollbackMintedKeyAsync(minted.Success.Record, now).ConfigureAwait(false);
         return new(updateResult.Error);
      }

      if (_revocationProvider is not null && _revocationProvider.IsRevoked(existing.PublicId.AsSpan()))
      {
         await RollbackMintedKeyAsync(minted.Success.Record, now).ConfigureAwait(false);
         return new(TokenError.Revoked("Cannot rotate a revoked API key."));
      }

      if (gracePeriod == TimeSpan.Zero)
      {
         _revocationProvider?.Revoke(existing.PublicId, ComputeRevocationExpiry(existing.ExpiresAtUtc, now));
      }

      EmitAudit(now, TokenAuditAction.ApiKeyRotated, existing.OwnerId, existing.TenantId, minted.Success.Record.PublicId, minted.Success.Record.PepperKeyId, succeeded: true, detail: $"Rotated from {existing.PublicId}");
      return minted;
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<TokenError>> RevokeAsync(string publicId, CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(publicId))
      {
         return new(TokenError.InvalidArgument("PublicId must not be empty."));
      }

      var now = _timeProvider.GetUtcNow();
      var existing = await _store.FindByPublicIdAsync(publicId, ct).ConfigureAwait(false);

      if (existing is null)
      {
         return new(TokenError.KeyNotFound(publicId));
      }

      var revoked = existing with
      {
         Status = ApiKeyStatus.Revoked,
         RevokedAtUtc = existing.RevokedAtUtc ?? now
      };

      var updateResult = await _store.UpdateAsync(revoked, ct).ConfigureAwait(false);

      if (updateResult.Failed)
      {
         return updateResult;
      }

      var revocationExpiry = ComputeRevocationExpiry(existing.ExpiresAtUtc, now);

      _revocationProvider?.Revoke(existing.PublicId, revocationExpiry);
      EmitAudit(now, TokenAuditAction.ApiKeyRevoked, existing.OwnerId, existing.TenantId, existing.PublicId, existing.PepperKeyId, succeeded: true);
      return new();
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, TokenError>> RevokeAllForOwnerAsync(
      string ownerId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(ownerId))
      {
         return new(TokenError.InvalidArgument("OwnerId must not be empty."));
      }

      var records = await _store.ListByOwnerAsync(ownerId, tenantId, ct).ConfigureAwait(false);
      var count = 0;
      TokenError? firstError = null;

      for (var i = 0; i < records.Count; i++)
      {
         if (records[i].Status == ApiKeyStatus.Revoked)
         {
            continue;
         }

         var res = await RevokeAsync(records[i].PublicId, ct).ConfigureAwait(false);

         if (res.Failed)
         {
            if (res.Error.Code != TokenErrorCode.KeyNotFound && firstError is null)
            {
               firstError = res.Error;
            }

            continue;
         }

         count++;
      }

      return firstError.HasValue ? new(firstError.Value) : new(count);
   }

   private async ValueTask RollbackMintedKeyAsync(ApiKeyRecord mintedRecord, DateTimeOffset now)
   {
      var rollbackRecord = mintedRecord with
      {
         Status = ApiKeyStatus.Revoked,
         RevokedAtUtc = now
      };

      try
      {
         await _store.UpdateAsync(rollbackRecord, CancellationToken.None).ConfigureAwait(false);
      }
      catch
      {
         // ignored
      }

      _revocationProvider?.Revoke(rollbackRecord.PublicId, ComputeRevocationExpiry(rollbackRecord.ExpiresAtUtc, now));
   }

   private DateTimeOffset ComputeRevocationExpiry(DateTimeOffset? recordExpiresAtUtc, DateTimeOffset now)
   {
      if (recordExpiresAtUtc.HasValue && recordExpiresAtUtc.Value > now)
      {
         return recordExpiresAtUtc.Value;
      }

      return _options.DefaultRevocationLifetime > DateTimeOffset.MaxValue - now
         ? DateTimeOffset.MaxValue
         : now.Add(_options.DefaultRevocationLifetime);
   }

   private async ValueTask<Result<IssuedApiKey, TokenError>> MintAndStoreAsync(
      string ownerId,
      string? tenantId,
      string name,
      string prefix,
      string envSegment,
      ApiKeyEnvironment environment,
      string[] scopes,
      string? permissionMask,
      DateTimeOffset? expiresAtUtc,
      string[] allowedCidrs,
      string[] allowedOrigins,
      TokenClaim[] metadata,
      string? parentPublicId,
      DateTimeOffset now,
      CancellationToken ct)
   {
      var built = BuildPlaintextAndRecord(
         ownerId,
         tenantId,
         name,
         prefix,
         envSegment,
         environment,
         scopes,
         permissionMask,
         expiresAtUtc,
         allowedCidrs,
         allowedOrigins,
         metadata,
         parentPublicId,
         now);

      if (built.Failed)
      {
         return built;
      }

      var storeRes = await _store.StoreAsync(built.Success.Record, ct).ConfigureAwait(false);

      if (storeRes.Failed)
      {
         return new(storeRes.Error);
      }

      EmitAudit(now, TokenAuditAction.ApiKeyCreated, ownerId, tenantId, built.Success.Record.PublicId, built.Success.Record.PepperKeyId, succeeded: true);
      return built;
   }

   private Result<IssuedApiKey, TokenError> BuildPlaintextAndRecord(
      string ownerId,
      string? tenantId,
      string name,
      string prefix,
      string envSegment,
      ApiKeyEnvironment environment,
      string[] scopes,
      string? permissionMask,
      DateTimeOffset? expiresAtUtc,
      string[] allowedCidrs,
      string[] allowedOrigins,
      TokenClaim[] metadata,
      string? parentPublicId,
      DateTimeOffset now)
   {
      var totalLen = prefix.Length + 1 + envSegment.Length + 1 + _options.PublicIdLength + 1 + _options.SecretLength + ApiKeyParser.ChecksumLength;

      if (totalLen > _options.MaxKeyLength)
      {
         return new(TokenError.PayloadTooLarge("Generated API key exceeds configured MaxKeyLength."));
      }

      Span<byte> pepperBuf = stackalloc byte[MaxPepperKeyBytes];
      Span<char> publicIdChars = stackalloc char[_options.PublicIdLength];
      Span<char> secretChars = stackalloc char[_options.SecretLength];
      var salt = new byte[SaltLength];
      var hash = new byte[HashLength];

      using var fullKeyOwner = SpanOwner<char>.Allocate(totalLen);
      var fullKeySpan = fullKeyOwner.Span;

      try
      {
         var pepperResult = _pepperKeyProvider.TryExportActiveKey(pepperBuf, out var pepperKeyId, out var pepperLen);

         if (pepperResult.Failed)
         {
            return new(pepperResult.Error);
         }

         if (pepperLen < 32 || pepperLen > MaxPepperKeyBytes || string.IsNullOrWhiteSpace(pepperKeyId))
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "API key pepper provider returned invalid key material or empty key identifier."));
         }

         Base62Codec.FillRandomBase62(publicIdChars);
         Base62Codec.FillRandomBase62(secretChars);
         RandomNumberGenerator.Fill(salt);

         var pos = 0;
         prefix.AsSpan().CopyTo(fullKeySpan[pos..]);
         pos += prefix.Length;
         fullKeySpan[pos++] = '_';
         envSegment.AsSpan().CopyTo(fullKeySpan[pos..]);
         pos += envSegment.Length;
         fullKeySpan[pos++] = '_';
         publicIdChars.CopyTo(fullKeySpan[pos..]);
         pos += publicIdChars.Length;
         fullKeySpan[pos++] = '_';
         secretChars.CopyTo(fullKeySpan[pos..]);
         pos += secretChars.Length;

         var crc = Crc32Checksum.ComputeAscii(fullKeySpan[..pos]);
         Base62Codec.EncodeUInt32Fixed6(crc, fullKeySpan.Slice(pos, ApiKeyParser.ChecksumLength));

         ComputeBoundSecretHash(
            pepperBuf[..pepperLen],
            salt,
            prefix.AsSpan(),
            envSegment.AsSpan(),
            publicIdChars,
            secretChars,
            hash);

         var publicId = new string(publicIdChars);
         var plaintext = new string(fullKeySpan);

         var record = new ApiKeyRecord
         {
            PublicId = publicId,
            Prefix = prefix,
            EnvironmentSegment = envSegment,
            Environment = environment,
            SecretHash = hash,
            Salt = salt,
            PepperKeyId = pepperKeyId,
            OwnerId = ownerId,
            TenantId = tenantId,
            Name = name,
            Scopes = [.. scopes],
            PermissionMask = permissionMask,
            AllowedCidrs = [.. allowedCidrs],
            AllowedOrigins = [.. allowedOrigins],
            Metadata = [.. metadata],
            CreatedAtUtc = now,
            ExpiresAtUtc = expiresAtUtc,
            Status = ApiKeyStatus.Active,
            ParentPublicId = parentPublicId
         };

         return new(new IssuedApiKey(plaintext, record));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(pepperBuf);
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(secretChars));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(fullKeySpan));
      }
   }

   private bool TryParseKeyMetadata(
      ReadOnlySpan<char> keySpan,
      ApiKeyValidationRequest? request,
      out string publicId,
      out string prefix,
      out string envSegment,
      out int secretOffset,
      out int secretLength,
      out TokenError error)
   {
      publicId = string.Empty;
      prefix = string.Empty;
      envSegment = string.Empty;
      secretOffset = 0;
      secretLength = 0;

      if (!ApiKeyParser.TryParse(keySpan, out var parsed, out var parseErrorCode, _options.MaxKeyLength))
      {
         error = TokenError.Create(parseErrorCode, parseErrorCode == TokenErrorCode.ChecksumMismatch
            ? "API key CRC-32 checksum verification failed."
            : "API key format is invalid.");
         return false;
      }

      if (request is not null)
      {
         if (!string.IsNullOrWhiteSpace(request.ExpectedPrefix)
            && !parsed.Prefix.Equals(request.ExpectedPrefix.AsSpan().Trim(), StringComparison.OrdinalIgnoreCase))
         {
            error = TokenError.Create(TokenErrorCode.PrefixMismatch, "API key prefix does not match expected prefix.");
            return false;
         }

         if (request.ExpectedEnvironment.HasValue && parsed.Environment != request.ExpectedEnvironment.Value)
         {
            error = TokenError.Create(TokenErrorCode.PrefixMismatch, "API key environment does not match expected environment.");
            return false;
         }

         if (!string.IsNullOrWhiteSpace(request.ExpectedCustomEnvironmentLabel)
            && (parsed.Environment != ApiKeyEnvironment.Custom
               || !parsed.EnvironmentSegment.Equals(request.ExpectedCustomEnvironmentLabel.AsSpan().Trim(), StringComparison.OrdinalIgnoreCase)))
         {
            error = TokenError.Create(TokenErrorCode.PrefixMismatch, "API key custom environment label does not match expected label.");
            return false;
         }
      }

      publicId = new string(parsed.PublicId);
      prefix = new string(parsed.Prefix);
      envSegment = new string(parsed.EnvironmentSegment);
      secretOffset = parsed.Prefix.Length + 1 + parsed.EnvironmentSegment.Length + 1 + parsed.PublicId.Length + 1;
      secretLength = parsed.Secret.Length;
      error = default;
      return true;
   }

   private VoidResult<TokenError> VerifySecretConstantTime(ApiKeyRecord record, ReadOnlySpan<char> candidateSecret)
   {
      Span<byte> pepperBuf = stackalloc byte[MaxPepperKeyBytes];
      Span<byte> computedHash = stackalloc byte[HashLength];

      try
      {
         var pepperResult = _pepperKeyProvider.TryExportKey(record.PepperKeyId.AsSpan(), pepperBuf, out var pepperLen);

         if (pepperResult.Failed)
         {
            return pepperResult;
         }

         if (pepperLen < 32 || pepperLen > MaxPepperKeyBytes)
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "API key pepper provider returned invalid key material."));
         }

         ComputeBoundSecretHash(
            pepperBuf[..pepperLen],
            record.Salt,
            record.Prefix.AsSpan(),
            record.EnvironmentSegment.AsSpan(),
            record.PublicId.AsSpan(),
            candidateSecret,
            computedHash);

         if (record.SecretHash.Length != HashLength
            || !CryptographicOperations.FixedTimeEquals(computedHash, record.SecretHash))
         {
            return new(TokenError.InvalidSignature("API key verification failed."));
         }

         return new();
      }
      finally
      {
         CryptographicOperations.ZeroMemory(pepperBuf);
         CryptographicOperations.ZeroMemory(computedHash);
      }
   }

   private static void ComputeBoundSecretHash(
      ReadOnlySpan<byte> pepperKey,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<char> prefix,
      ReadOnlySpan<char> envSegment,
      ReadOnlySpan<char> publicId,
      ReadOnlySpan<char> secret,
      Span<byte> destination32)
   {
      var materialLen = 8 + salt.Length + 1 + prefix.Length + 1 + envSegment.Length + 1 + publicId.Length + 1 + secret.Length;
      using var owner = SpanOwner<byte>.Allocate(materialLen);
      var buf = owner.Span;

      try
      {
         var pos = 0;
         "bsk-key1"u8.CopyTo(buf[pos..]);
         pos += 8;
         salt.CopyTo(buf[pos..]);
         pos += salt.Length;
         buf[pos++] = (byte)':';
         pos += Encoding.ASCII.GetBytes(prefix, buf[pos..]);
         buf[pos++] = (byte)':';
         pos += Encoding.ASCII.GetBytes(envSegment, buf[pos..]);
         buf[pos++] = (byte)':';
         pos += Encoding.ASCII.GetBytes(publicId, buf[pos..]);
         buf[pos++] = (byte)':';
         pos += Encoding.ASCII.GetBytes(secret, buf[pos..]);

         HMACSHA256.HashData(pepperKey, buf[..pos], destination32);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(buf);
      }
   }

   private static bool MatchesAnyOrigin(ReadOnlySpan<char> candidateOrigin, ReadOnlySpan<string> allowedOrigins)
   {
      for (var i = 0; i < allowedOrigins.Length; i++)
      {
         var allowed = allowedOrigins[i];

         if (!string.IsNullOrWhiteSpace(allowed)
            && candidateOrigin.Equals(allowed.AsSpan().Trim(), StringComparison.OrdinalIgnoreCase))
         {
            return true;
         }
      }

      return false;
   }

   private void EqualizeUnknownKeyTiming(
      ReadOnlySpan<char> prefix,
      ReadOnlySpan<char> envSegment,
      ReadOnlySpan<char> publicId,
      ReadOnlySpan<char> candidateSecret)
   {
      Span<byte> pepperBuf = stackalloc byte[MaxPepperKeyBytes];
      Span<byte> dummyHash = stackalloc byte[HashLength];

      try
      {
         var pepperRes = _pepperKeyProvider.TryExportActiveKey(pepperBuf, out _, out var pepperLen);
         ReadOnlySpan<byte> keySpan = !pepperRes.Failed && pepperLen > 0
            ? pepperBuf[..pepperLen]
            : DummyTimingSalt;

         ComputeBoundSecretHash(keySpan, DummyTimingSalt, prefix, envSegment, publicId, candidateSecret, dummyHash);
         _ = CryptographicOperations.FixedTimeEquals(dummyHash, dummyHash);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(pepperBuf);
         CryptographicOperations.ZeroMemory(dummyHash);
      }
   }

   private async ValueTask<ApiKeyRecord> TryRehashUnderActivePepperAsync(
      ApiKeyRecord record,
      ReadOnlyMemory<char> plaintextKey,
      int secretOffset,
      int secretLength,
      CancellationToken ct)
   {
      if (!TryComputeRehashedCredentials(record, plaintextKey.Span.Slice(secretOffset, secretLength), out var newSalt, out var newHash, out var activeKeyId))
      {
         return record;
      }

      var upgraded = await _store.UpdateSecretHashAsync(
         record.PublicId,
         record.PepperKeyId,
         newSalt,
         newHash,
         activeKeyId,
         ct).ConfigureAwait(false);

      return upgraded
         ? record with
         {
            Salt = newSalt,
            SecretHash = newHash,
            PepperKeyId = activeKeyId
         }
         : record;
   }

   private bool TryComputeRehashedCredentials(
      ApiKeyRecord record,
      ReadOnlySpan<char> candidateSecret,
      out byte[] newSalt,
      out byte[] newHash,
      out string activeKeyId)
   {
      newSalt = [];
      newHash = [];
      activeKeyId = string.Empty;

      Span<byte> pepperBuf = stackalloc byte[MaxPepperKeyBytes];

      try
      {
         var activeRes = _pepperKeyProvider.TryExportActiveKey(pepperBuf, out activeKeyId, out var pepperLen);

         if (activeRes.Failed
            || pepperLen < 32
            || pepperLen > MaxPepperKeyBytes
            || string.IsNullOrWhiteSpace(activeKeyId)
            || string.Equals(activeKeyId, record.PepperKeyId, StringComparison.Ordinal))
         {
            return false;
         }

         newSalt = new byte[SaltLength];
         newHash = new byte[HashLength];
         RandomNumberGenerator.Fill(newSalt);

         ComputeBoundSecretHash(
            pepperBuf[..pepperLen],
            newSalt,
            record.Prefix.AsSpan(),
            record.EnvironmentSegment.AsSpan(),
            record.PublicId.AsSpan(),
            candidateSecret,
            newHash);

         return true;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(pepperBuf);
      }
   }

   private static bool ContainsWhitespaceOrControlChars(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsWhiteSpace(value[i]) || char.IsControl(value[i]))
         {
            return true;
         }
      }

      return false;
   }

   private static bool ContainsControlChars(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            return true;
         }
      }

      return false;
   }

   private void EmitAudit(
      DateTimeOffset now,
      TokenAuditAction action,
      string? subjectId,
      string? tenantId,
      string? tokenId,
      string? keyId,
      bool succeeded,
      TokenErrorCode errorCode = TokenErrorCode.None,
      string? detail = null)
   {
      var evt = new TokenAuditEvent(
         now,
         action,
         TokenFormat.ApiKey,
         subjectId,
         tenantId,
         tokenId,
         keyId,
         succeeded,
         errorCode,
         detail);

      ShieldedAuditDispatcher.Emit(_auditSink, in evt);
   }
}
