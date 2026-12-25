using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Result of verifying a password against a PHC-formatted password hash string.
/// </summary>
public readonly record struct PasswordVerificationResult
{
   /// <summary>Gets the verification status.</summary>
   public PasswordVerificationStatus Status { get; init; }

   /// <summary>Gets the algorithm encoded in the stored hash when parsed.</summary>
   public PasswordHashAlgorithm Algorithm { get; init; }

   /// <summary>Gets the pepper key identifier encoded in the stored hash, if any.</summary>
   public string? PepperKeyId { get; init; }

   /// <summary>Gets the structured error when verification failed due to malformed input, policy, or missing pepper key.</summary>
   public TokenError? Error { get; init; }

   /// <summary>Gets a value indicating whether the supplied password matched the stored hash.</summary>
   public bool IsValid => Status is PasswordVerificationStatus.Success or PasswordVerificationStatus.SuccessRehashNeeded;

   /// <summary>Gets a value indicating whether the caller should rehash and persist the password using active parameters.</summary>
   public bool NeedsRehash => Status == PasswordVerificationStatus.SuccessRehashNeeded;

   /// <summary>Creates a failed verification result.</summary>
   public static PasswordVerificationResult Failed(TokenError? error = null, PasswordHashAlgorithm algorithm = PasswordHashAlgorithm.Argon2id, string? pepperKeyId = null)
      => new()
      {
         Status = PasswordVerificationStatus.Failed,
         Algorithm = algorithm,
         PepperKeyId = pepperKeyId,
         Error = error
      };

   /// <summary>Creates a successful verification result.</summary>
   public static PasswordVerificationResult Verified(PasswordHashAlgorithm algorithm, bool needsRehash, string? pepperKeyId = null)
      => new()
      {
         Status = needsRehash ? PasswordVerificationStatus.SuccessRehashNeeded : PasswordVerificationStatus.Success,
         Algorithm = algorithm,
         PepperKeyId = pepperKeyId
      };
}
