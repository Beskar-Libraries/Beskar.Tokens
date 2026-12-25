namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Pluggable RFC 8032 Ed25519 signature provider for PASETO <c>v4.public</c> operations.
/// </summary>
public interface IEd25519Provider
{
   /// <summary>Derives the 32-byte Ed25519 public key from a 32-byte private seed.</summary>
   public void DerivePublicKey(ReadOnlySpan<byte> seed32, Span<byte> publicKey32);

   /// <summary>Signs <paramref name="message"/> using a 32-byte private seed and writes the 64-byte Ed25519 signature.</summary>
   public void Sign(ReadOnlySpan<byte> seed32, ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> message, Span<byte> signature64);

   /// <summary>Verifies a 64-byte Ed25519 signature against a 32-byte public key, rejecting non-canonical encodings and malleable signatures.</summary>
   public bool Verify(ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64);
}
