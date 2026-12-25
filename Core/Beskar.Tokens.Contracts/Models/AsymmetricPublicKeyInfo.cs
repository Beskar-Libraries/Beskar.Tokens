using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Public metadata and key bytes for an asymmetric verification key (used for JWKS export and PASETO public verification).
/// </summary>
public readonly record struct AsymmetricPublicKeyInfo(
   string KeyId,
   AsymmetricKeyAlgorithm Algorithm,
   bool IsActive,
   bool IsRevoked,
   DateTimeOffset CreatedAtUtc,
   DateTimeOffset? ExpiresAtUtc,
   byte[] PublicKeyBytes);
