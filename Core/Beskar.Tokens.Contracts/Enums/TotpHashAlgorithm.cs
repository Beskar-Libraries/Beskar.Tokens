using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Supported HMAC hash algorithms for RFC 6238 TOTP and RFC 4226 HOTP generation.
/// </summary>
[FastEnum]
public enum TotpHashAlgorithm : byte
{
   /// <summary>HMAC-SHA1 (default authenticator app compatibility).</summary>
   Sha1 = 1,

   /// <summary>HMAC-SHA256.</summary>
   Sha256 = 2,

   /// <summary>HMAC-SHA512.</summary>
   Sha512 = 3
}
