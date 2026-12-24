using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Supported RFC 7518 JWS signing algorithms for <c>Beskar.Tokens</c>. Unsigned (<c>none</c>) tokens are unconditionally rejected.
/// </summary>
[FastEnum]
public enum JwtAlgorithm : byte
{
   /// <summary>HMAC using SHA-256 (minimum 256-bit key).</summary>
   HS256 = 1,

   /// <summary>HMAC using SHA-384 (minimum 384-bit key).</summary>
   HS384 = 2,

   /// <summary>HMAC using SHA-512 (minimum 512-bit key).</summary>
   HS512 = 3,

   /// <summary>ECDSA using NIST P-256 and SHA-256.</summary>
   ES256 = 4,

   /// <summary>ECDSA using NIST P-384 and SHA-384.</summary>
   ES384 = 5,

   /// <summary>ECDSA using NIST P-521 and SHA-512.</summary>
   ES512 = 6,

   /// <summary>RSASSA-PKCS1-v1_5 using SHA-256 (minimum 2048-bit key).</summary>
   RS256 = 7,

   /// <summary>RSASSA-PKCS1-v1_5 using SHA-384 (minimum 2048-bit key).</summary>
   RS384 = 8,

   /// <summary>RSASSA-PKCS1-v1_5 using SHA-512 (minimum 2048-bit key).</summary>
   RS512 = 9,

   /// <summary>RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (minimum 2048-bit key).</summary>
   PS256 = 10,

   /// <summary>RSASSA-PSS using SHA-384 and MGF1 with SHA-384 (minimum 2048-bit key).</summary>
   PS384 = 11,

   /// <summary>RSASSA-PSS using SHA-512 and MGF1 with SHA-512 (minimum 2048-bit key).</summary>
   PS512 = 12,

   /// <summary>Edwards-curve Digital Signature Algorithm using Ed25519 (RFC 8037).</summary>
   EdDSA = 13,

   /// <summary>FIPS 204 post-quantum Module-Lattice-Based Digital Signature Algorithm ML-DSA-44 (NIST Category 2, wire <c>alg: "ML-DSA-44"</c>).</summary>
   MLDsa44 = 14,

   /// <summary>FIPS 204 post-quantum Module-Lattice-Based Digital Signature Algorithm ML-DSA-65 (NIST Category 3, wire <c>alg: "ML-DSA-65"</c>).</summary>
   MLDsa65 = 15,

   /// <summary>FIPS 204 post-quantum Module-Lattice-Based Digital Signature Algorithm ML-DSA-87 (NIST Category 5 / CNSA 2.0, wire <c>alg: "ML-DSA-87"</c>).</summary>
   MLDsa87 = 16
}
