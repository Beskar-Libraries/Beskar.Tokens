using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Reflection-free, Span-based RFC 7519 / RFC 7515 JWT issuer, validator, and JWKS exporter.
/// </summary>
public interface IJwtTokenService
{
   /// <summary>Issues a signed compact JWS string.</summary>
   public Result<string, TokenError> Issue(JwtIssueRequest request);

   /// <summary>Validates a compact JWS string in-place over spans with strict algorithm allow-listing, duplicate-key rejection, and revocation checks.</summary>
   public Result<JwtValidationResult, TokenError> Validate(
      ReadOnlySpan<char> token,
      JwtValidationOptions? options = null);

   /// <summary>Parses the unverified protected header of a JWT without allocating intermediate byte arrays.</summary>
   public Result<JwtHeader, TokenError> PeekHeader(ReadOnlySpan<char> token);

   /// <summary>Exports all non-revoked asymmetric public keys as a reflection-free RFC 7517 JWKS JSON document.</summary>
   public string ExportJwksJson();
}
