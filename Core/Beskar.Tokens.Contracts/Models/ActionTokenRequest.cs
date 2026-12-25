using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Parameters for minting a signed or AES-256-GCM encrypted one-time action token (magic link, verification, password reset, invite).
/// </summary>
public sealed class ActionTokenRequest
{
   /// <summary>Gets or sets the cryptographically bound token purpose.</summary>
   public ActionTokenPurpose Purpose { get; init; } = ActionTokenPurpose.MagicLinkLogin;

   /// <summary>Gets or sets a custom purpose label when <see cref="Purpose"/> is <see cref="ActionTokenPurpose.Custom"/>.</summary>
   public string? CustomPurpose { get; init; }

   /// <summary>Gets or sets the subject identifier associated with this action.</summary>
   public required string SubjectId { get; init; }

   /// <summary>Gets or sets an optional tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets or sets the bound target (for example, normalized email address, phone number, or device ID).</summary>
   public string? Target { get; init; }

   /// <summary>Gets or sets the token validity window (defaults to 15 minutes).</summary>
   public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets whether the token is single-use (defaults to <see langword="true"/>).</summary>
   public bool SingleUse { get; init; } = true;

   /// <summary>Gets or sets maximum allowed uses when <see cref="SingleUse"/> is <see langword="false"/> (defaults to 1).</summary>
   public int MaxUses { get; init; } = 1;

   /// <summary>Gets or sets whether to encrypt the payload with AES-256-GCM so target PII is never visible in URLs or server logs (defaults to <see langword="true"/>).</summary>
   public bool EncryptPayload { get; init; } = true;

   /// <summary>Gets or sets an optional caller binding context (such as session ID, IP subnet, or device hash) bound via MAC/AAD without storing plaintext.</summary>
   public string? BindingContext { get; init; }

   /// <summary>Gets or sets an optional explicit token identifier. Auto-generated when omitted.</summary>
   public string? TokenId { get; init; }

   /// <summary>Gets or sets an optional signing/encryption key identifier override.</summary>
   public string? KeyId { get; init; }

   /// <summary>Gets or sets optional non-sensitive metadata claims.</summary>
   public TokenClaim[] Metadata { get; init; } = [];
}
