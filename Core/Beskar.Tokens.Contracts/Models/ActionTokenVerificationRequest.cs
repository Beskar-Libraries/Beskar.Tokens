using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Verification and optional atomic consumption parameters for a one-time action token.
/// </summary>
public sealed class ActionTokenVerificationRequest
{
   /// <summary>Gets or sets the expected token purpose (always enforced).</summary>
   public required ActionTokenPurpose ExpectedPurpose { get; init; }

   /// <summary>Gets or sets the expected custom purpose label when <see cref="ExpectedPurpose"/> is <see cref="ActionTokenPurpose.Custom"/>.</summary>
   public string? ExpectedCustomPurpose { get; init; }

   /// <summary>Gets or sets an optional expected subject identifier.</summary>
   public string? ExpectedSubjectId { get; init; }

   /// <summary>Gets or sets an optional expected tenant identifier.</summary>
   public string? ExpectedTenantId { get; init; }

   /// <summary>Gets or sets an optional expected target (for example, normalized email address).</summary>
   public string? ExpectedTarget { get; init; }

   /// <summary>Gets or sets the caller binding context required to match when the token was issued with a binding context.</summary>
   public string? BindingContext { get; init; }

   /// <summary>Gets or sets whether to atomically consume a use upon successful verification (defaults to <see langword="true"/>).</summary>
   public bool Consume { get; init; } = true;

   /// <summary>Gets or sets whether to reject signed-only tokens and require AES-256-GCM encrypted action tokens.</summary>
   public bool RequireEncrypted { get; init; }
}
