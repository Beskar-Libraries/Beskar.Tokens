using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Strict fail-closed validation policy for incoming JWTs.
/// </summary>
public sealed class JwtValidationOptions
{
   /// <summary>Gets or sets the explicit allow-list of accepted signing algorithms. Empty defaults to rejecting unknown algorithms unless specified.</summary>
   public JwtAlgorithm[] AllowedAlgorithms { get; init; } = [JwtAlgorithm.HS256, JwtAlgorithm.ES256, JwtAlgorithm.ES384];

   /// <summary>Gets or sets the expected issuer (<c>iss</c>). When non-null, tokens must match exactly.</summary>
   public string? ExpectedIssuer { get; init; }

   /// <summary>Gets or sets the expected audience (<c>aud</c>). When non-null, at least one token audience must match.</summary>
   public string? ExpectedAudience { get; init; }

   /// <summary>Gets or sets an optional required <c>typ</c> header (for example, <c>"at+jwt"</c>).</summary>
   public string? RequiredType { get; init; }

   /// <summary>Gets or sets an optional required subject (<c>sub</c>).</summary>
   public string? ExpectedSubject { get; init; }

   /// <summary>Gets or sets required scopes that must all be present in the token.</summary>
   public string[] RequiredScopes { get; init; } = [];

   /// <summary>Gets or sets whether the <c>exp</c> claim is mandatory (defaults to <see langword="true"/>).</summary>
   public bool RequireExpiration { get; init; } = true;

   /// <summary>Gets or sets whether a non-empty <c>jti</c> claim is mandatory.</summary>
   public bool RequireTokenId { get; init; }

   /// <summary>Gets or sets whether a non-empty <c>kid</c> header is mandatory (disabling keyless ring fallback).</summary>
   public bool RequireKeyId { get; init; }

   /// <summary>Gets or sets maximum allowed clock skew when validating <c>exp</c>, <c>nbf</c>, and <c>iat</c> (defaults to 30 seconds).</summary>
   public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(30);

   /// <summary>Gets or sets an optional minimum accepted <c>iat</c> timestamp (for global session invalidation).</summary>
   public DateTimeOffset? MinIssuedAtUtc { get; init; }

   /// <summary>Gets or sets the maximum accepted encoded JWT character length (defaults to 16,384).</summary>
   public int MaxTokenLength { get; init; } = 16_384;

   /// <summary>Gets or sets whether to verify token revocation via <c>ITokenRevocationProvider</c> (defaults to <see langword="true"/>).</summary>
   public bool CheckRevocation { get; init; } = true;
}
