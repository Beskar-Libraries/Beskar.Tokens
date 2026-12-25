using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Verified PASETO v3/v4 token claims, protocol metadata, and authenticated footer.
/// </summary>
public sealed class PasetoValidationResult
{
   /// <summary>Gets the verified PASETO protocol version.</summary>
   public PasetoVersion Version { get; init; }

   /// <summary>Gets the verified PASETO purpose (<c>local</c> or <c>public</c>).</summary>
   public PasetoPurpose Purpose { get; init; }

   /// <summary>Gets the key identifier used to decrypt or verify the token.</summary>
   public required string VerifiedKeyId { get; init; }

   /// <summary>Gets the raw UTF-8 footer string when present.</summary>
   public string? Footer { get; init; }

   /// <summary>Gets the subject (<c>sub</c>).</summary>
   public string? Subject { get; init; }

   /// <summary>Gets the issuer (<c>iss</c>).</summary>
   public string? Issuer { get; init; }

   /// <summary>Gets the audience (<c>aud</c>).</summary>
   public string? Audience { get; init; }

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

   /// <summary>Gets the optional authentication timestamp (<c>auth_time</c>).</summary>
   public DateTimeOffset? AuthTimeUtc { get; init; }

   /// <summary>Gets granted scopes.</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets assigned roles.</summary>
   public string[] Roles { get; init; } = [];

   /// <summary>Gets the optional compact compiled permission bitmask (<c>prm</c>).</summary>
   public string? PermissionMask { get; init; }

   /// <summary>Gets authentication method references (<c>amr</c>).</summary>
   public string[] AuthMethods { get; init; } = [];

   /// <summary>Gets additional custom scalar claims.</summary>
   public TokenClaim[] CustomClaims { get; init; } = [];
}
