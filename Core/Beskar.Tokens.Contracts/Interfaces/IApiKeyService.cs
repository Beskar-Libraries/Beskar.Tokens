using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Manages prefixed API keys (<c>bsk_live_...</c>) with local CRC-32 typo rejection, constant-time peppered hash verification,
/// scope/CIDR/origin enforcement, zero-downtime grace-window rotation, and revocation.
/// </summary>
public interface IApiKeyService
{
   /// <summary>Mints a new prefixed API key, persists only its salted keyed hash, and returns the plaintext key once.</summary>
   public ValueTask<Result<IssuedApiKey, TokenError>> CreateAsync(
      ApiKeyCreateRequest request,
      CancellationToken ct = default);

   /// <summary>Validates a plaintext API key using span parsing, CRC-32 check, constant-time hash comparison, and policy enforcement.</summary>
   public ValueTask<Result<ApiKeyValidationResult, TokenError>> ValidateAsync(
      ReadOnlyMemory<char> plaintextKey,
      ApiKeyValidationRequest? request = null,
      CancellationToken ct = default);

   /// <summary>Rotates an active API key, minting a successor (with optional new expiry) and keeping the predecessor valid for <paramref name="gracePeriod"/>.</summary>
   public ValueTask<Result<IssuedApiKey, TokenError>> RotateAsync(
      string publicId,
      TimeSpan gracePeriod,
      DateTimeOffset? newExpiresAtUtc = null,
      CancellationToken ct = default);

   /// <summary>Immediately revokes an API key by its public identifier and notifies the revocation provider.</summary>
   public ValueTask<VoidResult<TokenError>> RevokeAsync(
      string publicId,
      CancellationToken ct = default);

   /// <summary>Immediately revokes all active or rotating API keys belonging to <paramref name="ownerId"/>.</summary>
   public ValueTask<Result<int, TokenError>> RevokeAllForOwnerAsync(
      string ownerId,
      string? tenantId = null,
      CancellationToken ct = default);
}
