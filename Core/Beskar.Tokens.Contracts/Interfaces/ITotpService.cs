using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// RFC 6238 TOTP, RFC 4226 HOTP, <c>otpauth://</c> enrollment, replay-protected verification, and single-use recovery code service.
/// </summary>
public interface ITotpService
{
   /// <summary>Generates a cryptographically random Base32 TOTP secret and standards-compliant <c>otpauth://</c> enrollment URI.</summary>
   public Result<TotpEnrollment, TokenError> CreateEnrollment(
      string issuer,
      string accountName,
      TotpOptions? options = null);

   /// <summary>Computes an RFC 4226 HOTP code directly into <paramref name="destination"/> with zero heap allocations.</summary>
   public bool TryComputeHotp(
      ReadOnlySpan<byte> secret,
      long counter,
      Span<char> destination,
      out int charsWritten,
      TotpOptions? options = null);

   /// <summary>Computes an RFC 6238 TOTP code for the current (or provided) UTC timestamp into <paramref name="destination"/> with zero heap allocations.</summary>
   public bool TryComputeTotp(
      ReadOnlySpan<byte> secret,
      Span<char> destination,
      out int charsWritten,
      DateTimeOffset? timestampUtc = null,
      TotpOptions? options = null);

   /// <summary>Verifies a user-supplied TOTP code in constant time across the configured drift window, optionally enforcing replay protection and lockout for <paramref name="subjectKey"/>.</summary>
   public Result<TotpVerificationResult, TokenError> VerifyTotp(
      ReadOnlySpan<byte> secret,
      ReadOnlySpan<char> code,
      string? subjectKey = null,
      TotpOptions? options = null);

   /// <summary>Verifies a user-supplied TOTP code using a Base32-encoded secret.</summary>
   public Result<TotpVerificationResult, TokenError> VerifyTotpBase32(
      ReadOnlySpan<char> secretBase32,
      ReadOnlySpan<char> code,
      string? subjectKey = null,
      TotpOptions? options = null);

   /// <summary>
   /// Verifies an RFC 4226 HOTP code in constant time across <c>[expectedCounter, expectedCounter + lookAheadWindow]</c>
   /// and returns the next counter value to persist (<c>matchedCounter + 1</c>).
   /// </summary>
   public Result<long, TokenError> VerifyHotp(
      ReadOnlySpan<byte> secret,
      ReadOnlySpan<char> code,
      long expectedCounter,
      int lookAheadWindow = 5,
      string? subjectKey = null,
      TotpOptions? options = null);

   /// <summary>Generates a batch of cryptographically random recovery codes and their salted hashes.</summary>
   public Result<RecoveryCodeBatch, TokenError> GenerateRecoveryCodes(
      int count = 10,
      int segmentCount = 3,
      int segmentLength = 4);

   /// <summary>Verifies a candidate recovery code in constant time against <paramref name="hashedCodes"/> and returns the matched index.</summary>
   public Result<int, TokenError> VerifyRecoveryCode(
      ReadOnlySpan<char> candidateCode,
      ReadOnlySpan<HashedRecoveryCode> hashedCodes,
      string? subjectKey = null);
}
