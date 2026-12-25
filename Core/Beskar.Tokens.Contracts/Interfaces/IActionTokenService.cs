using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Issues, validates, and atomically consumes signed or AES-256-GCM encrypted one-time action tokens
/// (magic links, email verification, password reset, MFA step-up challenges, and invites).
/// </summary>
public interface IActionTokenService
{
   /// <summary>Mints a signed or AES-256-GCM encrypted one-time action token bound to purpose, subject, target, and optional caller context.</summary>
   public Result<IssuedActionToken, TokenError> Issue(ActionTokenRequest request);

   /// <summary>Validates (and optionally consumes) an action token with constant-time authentication and strict purpose/subject/target/binding checks.</summary>
   public Result<ActionTokenPayload, TokenError> Validate(
      ReadOnlySpan<char> token,
      ActionTokenVerificationRequest request);

   /// <summary>Revokes an outstanding action token identifier prior to expiration.</summary>
   public void Revoke(string tokenId, DateTimeOffset expiresAtUtc);
}
