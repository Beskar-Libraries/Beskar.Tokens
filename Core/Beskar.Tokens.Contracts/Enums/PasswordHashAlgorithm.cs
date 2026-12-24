using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Identifies the password hashing algorithm encoded in a PHC-formatted password hash string.
/// </summary>
[FastEnum]
public enum PasswordHashAlgorithm : byte
{
   /// <summary>RFC 9106 Argon2id hybrid memory-hard key derivation function (recommended default).</summary>
   Argon2id = 0,

   /// <summary>RFC 9106 Argon2i data-independent memory-hard key derivation function (verification only).</summary>
   Argon2i = 1,

   /// <summary>RFC 9106 Argon2d data-dependent memory-hard key derivation function (verification only).</summary>
   Argon2d = 2,

   /// <summary>Legacy PBKDF2-HMAC-SHA512 format supported for transparent migration to Argon2id.</summary>
   Pbkdf2Sha512 = 3,

   /// <summary>Legacy PBKDF2-HMAC-SHA256 format supported for transparent migration to Argon2id.</summary>
   Pbkdf2Sha256 = 4
}
