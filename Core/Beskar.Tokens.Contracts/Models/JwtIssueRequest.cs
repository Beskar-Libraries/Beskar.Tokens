using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Parameters for issuing a signed RFC 7519 JSON Web Token.
/// </summary>
public sealed class JwtIssueRequest
{
   /// <summary>Gets or sets the signing algorithm (defaults to <see cref="JwtAlgorithm.HS256"/>).</summary>
   public JwtAlgorithm Algorithm { get; init; } = JwtAlgorithm.HS256;

   /// <summary>Gets or sets an optional explicit key identifier (<c>kid</c>). Defaults to the provider's active key.</summary>
   public string? KeyId { get; init; }

   /// <summary>Gets or sets the JWT <c>typ</c> header value (defaults to <c>"JWT"</c>).</summary>
   public string Type { get; init; } = "JWT";

   /// <summary>Gets or sets the subject (<c>sub</c>).</summary>
   public required string Subject { get; init; }

   /// <summary>Gets or sets the issuer (<c>iss</c>).</summary>
   public string? Issuer { get; init; }

   /// <summary>Gets or sets one or more audiences (<c>aud</c>).</summary>
   public string[] Audiences { get; init; } = [];

   /// <summary>Gets or sets an optional explicit token identifier (<c>jti</c>). Auto-generated when omitted.</summary>
   public string? TokenId { get; init; }

   /// <summary>Gets or sets an optional tenant identifier (<c>tid</c>).</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets or sets the token lifetime relative to issue time (defaults to 15 minutes).</summary>
   public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets an optional not-before UTC timestamp (<c>nbf</c>).</summary>
   public DateTimeOffset? NotBeforeUtc { get; init; }

   /// <summary>Gets or sets optional authentication timestamp (<c>auth_time</c>).</summary>
   public DateTimeOffset? AuthTimeUtc { get; init; }

   /// <summary>Gets or sets granted OAuth2 scopes (<c>scope</c>).</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets or sets assigned roles (<c>roles</c>).</summary>
   public string[] Roles { get; init; } = [];

   /// <summary>Gets or sets an optional compact compiled permission bitmask (<c>prm</c>).</summary>
   public string? PermissionMask { get; init; }

   /// <summary>Gets or sets optional authentication methods (<c>amr</c>, such as <c>"pwd"</c>, <c>"mfa"</c>, <c>"otp"</c>).</summary>
   public string[] AuthMethods { get; init; } = [];

   /// <summary>Gets or sets optional custom scalar claims.</summary>
   public TokenClaim[] CustomClaims { get; init; } = [];
}
