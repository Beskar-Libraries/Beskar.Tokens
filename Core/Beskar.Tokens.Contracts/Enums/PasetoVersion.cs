using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Supported PASETO protocol versions.
/// </summary>
[FastEnum]
public enum PasetoVersion : byte
{
   /// <summary>PASETO Version 3 (NIST/FIPS: AES-256-CTR + HMAC-SHA384 / ECDSA P-384).</summary>
   V3 = 3,

   /// <summary>PASETO Version 4 (Modern ARX/EdDSA: XChaCha20 + BLAKE2b / Ed25519).</summary>
   V4 = 4
}
