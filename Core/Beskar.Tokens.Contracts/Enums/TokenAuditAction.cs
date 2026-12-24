using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Security lifecycle actions emitted to <c>ITokenAuditSink</c> and <c>Beskar.Audit</c>.
/// </summary>
[FastEnum]
public enum TokenAuditAction : byte
{
   /// <summary>A new API key was minted.</summary>
   ApiKeyCreated = 1,

   /// <summary>An API key was successfully validated.</summary>
   ApiKeyValidated = 2,

   /// <summary>An API key was rotated to a successor key.</summary>
   ApiKeyRotated = 3,

   /// <summary>An API key was revoked.</summary>
   ApiKeyRevoked = 4,

   /// <summary>An API key failed validation.</summary>
   ApiKeyValidationFailed = 5,

   /// <summary>A JWT was issued.</summary>
   JwtIssued = 6,

   /// <summary>A JWT was successfully validated.</summary>
   JwtValidated = 7,

   /// <summary>A JWT failed validation.</summary>
   JwtValidationFailed = 8,

   /// <summary>A PASETO token was issued.</summary>
   PasetoIssued = 9,

   /// <summary>A PASETO token was successfully validated.</summary>
   PasetoValidated = 10,

   /// <summary>A PASETO token failed validation.</summary>
   PasetoValidationFailed = 11,

   /// <summary>A one-time action or magic-link token was issued.</summary>
   ActionTokenIssued = 12,

   /// <summary>A one-time action or magic-link token was validated or consumed.</summary>
   ActionTokenConsumed = 13,

   /// <summary>A one-time action or magic-link token failed validation or consumption.</summary>
   ActionTokenValidationFailed = 14,

   /// <summary>A TOTP enrollment was generated.</summary>
   TotpEnrolled = 15,

   /// <summary>A TOTP or HOTP code was verified.</summary>
   TotpVerified = 16,

   /// <summary>A TOTP or HOTP code failed verification or replay check.</summary>
   TotpVerificationFailed = 17,

   /// <summary>A subject was locked out due to excessive failed MFA attempts.</summary>
   TotpLockedOut = 18,

   /// <summary>Recovery codes were generated.</summary>
   RecoveryCodesGenerated = 19,

   /// <summary>A single-use recovery code was consumed.</summary>
   RecoveryCodeConsumed = 20,

   /// <summary>A recovery code verification failed.</summary>
   RecoveryCodeFailed = 21,

   /// <summary>A token identifier was explicitly revoked.</summary>
   TokenRevoked = 22,

   /// <summary>A one-time action or magic-link token was validated without being consumed.</summary>
   ActionTokenValidated = 23,

   /// <summary>A password was verified cleanly against its stored PHC hash.</summary>
   PasswordVerified = 24,

   /// <summary>A password verification failed or was rejected by policy.</summary>
   PasswordVerificationFailed = 25,

   /// <summary>A password hash was upgraded to newer Argon2id cost parameters or a rotated pepper key.</summary>
   PasswordRehashed = 26
}
