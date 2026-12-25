using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Provides versioned symmetric cryptographic keys for HMAC JWTs, PASETO local tokens, API key peppering, and action tokens.
/// Copies key bytes directly into caller-owned spans so callers can deterministically zero memory in <c>finally</c>.
/// </summary>
public interface ISymmetricTokenKeyProvider
{
   /// <summary>Copies the active key material into <paramref name="destination"/> and outputs its identifier and byte length.</summary>
   public VoidResult<TokenError> TryExportActiveKey(
      Span<byte> destination,
      out string keyId,
      out int bytesWritten);

   /// <summary>Copies a specific versioned key's material into <paramref name="destination"/> for verification or decryption.</summary>
   public VoidResult<TokenError> TryExportKey(
      ReadOnlySpan<char> keyId,
      Span<byte> destination,
      out int bytesWritten);
}
