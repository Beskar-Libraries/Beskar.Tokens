using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Provides isolated, versioned server-side pepper keys for password hashing and transparent key rotation.
/// Copies key material directly into caller-owned spans so callers can deterministically zero buffers in <c>finally</c>.
/// </summary>
public interface IPasswordPepperProvider
{
   /// <summary>Copies the active pepper key bytes into <paramref name="destination"/> and outputs its key identifier and byte length.</summary>
   public VoidResult<TokenError> TryExportActivePepper(
      Span<byte> destination,
      out string keyId,
      out int bytesWritten);

   /// <summary>Copies a specific versioned pepper key into <paramref name="destination"/> for verifying older password hashes.</summary>
   public VoidResult<TokenError> TryExportPepper(
      ReadOnlySpan<char> keyId,
      Span<byte> destination,
      out int bytesWritten);
}
