namespace Beskar.Tokens.Crypto;

/// <summary>
/// RFC 9106 Argon2 variant numeric identifiers encoded into initial hash <c>H0</c> and address blocks.
/// </summary>
internal enum Argon2Type : uint
{
   /// <summary>Data-dependent memory access (RFC 9106 type 0).</summary>
   Argon2d = 0,

   /// <summary>Data-independent memory access (RFC 9106 type 1).</summary>
   Argon2i = 1,

   /// <summary>Hybrid Argon2id: data-independent first half of first pass, data-dependent thereafter (RFC 9106 type 2).</summary>
   Argon2id = 2
}
