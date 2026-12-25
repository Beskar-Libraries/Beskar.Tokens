using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Verified payload extracted from a signed or encrypted one-time action token.
/// </summary>
public sealed class ActionTokenPayload
{
   /// <summary>Gets the unique token identifier.</summary>
   public required string TokenId { get; init; }

   /// <summary>Gets the cryptographically bound purpose.</summary>
   public ActionTokenPurpose Purpose { get; init; }

   /// <summary>Gets the custom purpose label when <see cref="Purpose"/> is <see cref="ActionTokenPurpose.Custom"/>.</summary>
   public string? CustomPurpose { get; init; }

   /// <summary>Gets the subject identifier.</summary>
   public required string SubjectId { get; init; }

   /// <summary>Gets the optional tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets the bound target (for example, email address or resource ID).</summary>
   public string? Target { get; init; }

   /// <summary>Gets the UTC issue timestamp.</summary>
   public DateTimeOffset IssuedAtUtc { get; init; }

   /// <summary>Gets the UTC expiration timestamp.</summary>
   public DateTimeOffset ExpiresAtUtc { get; init; }

   /// <summary>Gets whether the token is single-use.</summary>
   public bool SingleUse { get; init; }

   /// <summary>Gets the maximum allowed uses.</summary>
   public int MaxUses { get; init; }

   /// <summary>Gets whether the wire token was encrypted with AES-256-GCM.</summary>
   public bool WasEncrypted { get; init; }

   /// <summary>Gets the key identifier used to sign or encrypt the token.</summary>
   public required string KeyId { get; init; }

   /// <summary>Gets optional non-sensitive metadata claims.</summary>
   public TokenClaim[] Metadata { get; init; } = [];
}
