using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Asymmetric key families supported by <c>IAsymmetricTokenKeyProvider</c>.
/// </summary>
[FastEnum]
public enum AsymmetricKeyAlgorithm : byte
{
   /// <summary>ECDSA over NIST P-256 (ES256).</summary>
   EcdsaP256 = 1,

   /// <summary>ECDSA over NIST P-384 (ES384 / PASETO v3.public).</summary>
   EcdsaP384 = 2,

   /// <summary>ECDSA over NIST P-521 (ES512).</summary>
   EcdsaP521 = 3,

   /// <summary>RSA 2048-bit key (RS/PS 256/384/512).</summary>
   Rsa2048 = 4,

   /// <summary>RSA 3072-bit key (RS/PS 256/384/512).</summary>
   Rsa3072 = 5,

   /// <summary>RSA 4096-bit key (RS/PS 256/384/512).</summary>
   Rsa4096 = 6,

   /// <summary>Ed25519 Edwards-curve key (EdDSA / PASETO v4.public).</summary>
   Ed25519 = 7,

   /// <summary>FIPS 204 post-quantum ML-DSA-44 key (NIST Category 2, 1,312-byte public key, 2,420-byte signature).</summary>
   MLDsa44 = 8,

   /// <summary>FIPS 204 post-quantum ML-DSA-65 key (NIST Category 3, 1,952-byte public key, 3,309-byte signature).</summary>
   MLDsa65 = 9,

   /// <summary>FIPS 204 post-quantum ML-DSA-87 key (NIST Category 5 / CNSA 2.0, 2,592-byte public key, 4,627-byte signature).</summary>
   MLDsa87 = 10
}
