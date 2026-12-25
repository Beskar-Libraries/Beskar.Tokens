using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// State-of-the-art memory-hard password hasher producing versioned PHC strings with RFC 9106 Argon2id,
/// optional rotatable server-side peppers, associated-data account binding, and transparent rehash upgrades.
/// </summary>
public interface IPasswordHasher
{
   /// <summary>Hashes <paramref name="password"/> using RFC 9106 Argon2id and returns a PHC-formatted string.</summary>
   public Result<string, TokenError> HashPassword(
      ReadOnlySpan<char> password,
      ReadOnlySpan<byte> associatedData = default);

   /// <summary>Verifies <paramref name="password"/> in constant time against <paramref name="encodedHash"/>.</summary>
   public PasswordVerificationResult VerifyPassword(
      ReadOnlySpan<char> password,
      ReadOnlySpan<char> encodedHash,
      ReadOnlySpan<byte> associatedData = default);

   /// <summary>Determines whether <paramref name="encodedHash"/> should be rehashed due to algorithm, cost, or pepper rotation.</summary>
   public bool NeedsRehash(ReadOnlySpan<char> encodedHash);

   /// <summary>
   /// Executes a full dummy Argon2id derivation with active cost parameters to mitigate account-enumeration
   /// timing side channels when an account lookup returns no user.
   /// </summary>
   public void VerifyDummy(ReadOnlySpan<char> password);
}
