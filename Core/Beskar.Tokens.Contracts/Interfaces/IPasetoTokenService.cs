using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Reflection-free, Span-based PASETO v3 and v4 token issuer and validator supporting <c>v3.local</c>,
/// <c>v3.public</c>, <c>v4.local</c>, and <c>v4.public</c> with footers and implicit assertions.
/// </summary>
public interface IPasetoTokenService
{
   /// <summary>Issues a PASETO v3 or v4 token (encrypted for <c>local</c>, signed for <c>public</c>).</summary>
   public Result<string, TokenError> Issue(PasetoIssueRequest request);

   /// <summary>Validates and decrypts or verifies a PASETO v3 or v4 token.</summary>
   public Result<PasetoValidationResult, TokenError> Validate(
      ReadOnlySpan<char> token,
      PasetoValidationOptions? options = null);
}
