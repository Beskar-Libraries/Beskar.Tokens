using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Identifies the authentication token or credential format.
/// </summary>
[FastEnum]
public enum TokenFormat : byte
{
   /// <summary>Prefixed API key (for example, <c>bsk_live_...</c>).</summary>
   ApiKey = 1,

   /// <summary>JSON Web Token (RFC 7519 / RFC 7515).</summary>
   Jwt = 2,

   /// <summary>PASETO v3.local symmetric encrypted token.</summary>
   PasetoV3Local = 3,

   /// <summary>PASETO v3.public ECDSA P-384 signed token.</summary>
   PasetoV3Public = 4,

   /// <summary>PASETO v4.local XChaCha20 + BLAKE2b encrypted token.</summary>
   PasetoV4Local = 5,

   /// <summary>PASETO v4.public Ed25519 signed token.</summary>
   PasetoV4Public = 6,

   /// <summary>Signed or encrypted one-time action / magic-link token.</summary>
   ActionToken = 7,

   /// <summary>RFC 6238 time-based one-time password.</summary>
   Totp = 8,

   /// <summary>RFC 4226 HMAC-based one-time password.</summary>
   Hotp = 9,

   /// <summary>Single-use MFA recovery code.</summary>
   RecoveryCode = 10,

   /// <summary>PHC-encoded password hash (Argon2id or legacy PBKDF2).</summary>
   PasswordHash = 11
}
