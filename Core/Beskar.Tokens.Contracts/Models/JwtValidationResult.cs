namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Verified header and parsed claims returned upon successful JWT validation.
/// </summary>
public sealed class JwtValidationResult
{
   /// <summary>Gets the verified JWT protected header.</summary>
   public required JwtHeader Header { get; init; }

   /// <summary>Gets the key identifier used to verify the signature.</summary>
   public required string VerifiedKeyId { get; init; }

   /// <summary>Gets the subject (<c>sub</c>).</summary>
   public string? Subject { get; init; }

   /// <summary>Gets the issuer (<c>iss</c>).</summary>
   public string? Issuer { get; init; }

   /// <summary>Gets the audience list (<c>aud</c>).</summary>
   public string[] Audiences { get; init; } = [];

   /// <summary>Gets the unique token identifier (<c>jti</c>).</summary>
   public string? TokenId { get; init; }

   /// <summary>Gets the tenant identifier (<c>tid</c>).</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets the UTC issued-at timestamp (<c>iat</c>).</summary>
   public DateTimeOffset? IssuedAtUtc { get; init; }

   /// <summary>Gets the UTC not-before timestamp (<c>nbf</c>).</summary>
   public DateTimeOffset? NotBeforeUtc { get; init; }

   /// <summary>Gets the UTC expiration timestamp (<c>exp</c>).</summary>
   public DateTimeOffset? ExpiresAtUtc { get; init; }

   /// <summary>Gets the UTC authentication timestamp (<c>auth_time</c>).</summary>
   public DateTimeOffset? AuthTimeUtc { get; init; }

   /// <summary>Gets granted OAuth2 scopes (<c>scope</c> / <c>scp</c>).</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets assigned roles (<c>roles</c>).</summary>
   public string[] Roles { get; init; } = [];

   /// <summary>Gets the optional compact compiled permission bitmask (<c>prm</c>).</summary>
   public string? PermissionMask { get; init; }

   /// <summary>Gets the authentication method references (<c>amr</c>).</summary>
   public string[] AuthMethods { get; init; } = [];

   /// <summary>Gets additional custom scalar claims.</summary>
   public TokenClaim[] CustomClaims { get; init; } = [];
}
