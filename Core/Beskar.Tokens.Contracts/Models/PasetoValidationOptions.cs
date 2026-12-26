using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Strict fail-closed validation policy for incoming PASETO v3 and v4 tokens.
/// </summary>
public sealed class PasetoValidationOptions
{
   /// <summary>Gets or sets accepted PASETO versions.</summary>
   public PasetoVersion[] AllowedVersions { get; init; } = [PasetoVersion.V3, PasetoVersion.V4];

   /// <summary>Gets or sets accepted PASETO purposes.</summary>
   public PasetoPurpose[] AllowedPurposes { get; init; } = [PasetoPurpose.Local, PasetoPurpose.Public];

   /// <summary>Gets or sets the expected issuer (<c>iss</c>).</summary>
   public string? ExpectedIssuer { get; init; }

   /// <summary>Gets or sets the expected audience (<c>aud</c>).</summary>
   public string? ExpectedAudience { get; init; }

   /// <summary>Gets or sets an optional expected subject (<c>sub</c>).</summary>
   public string? ExpectedSubject { get; init; }

   /// <summary>Gets or sets required scopes that must all be granted.</summary>
   public string[] RequiredScopes { get; init; } = [];

   /// <summary>Gets or sets optional expected implicit assertion bytes that must match the issuer's binding exactly.</summary>
   public ReadOnlyMemory<byte> ImplicitAssertion { get; init; }

   /// <summary>Gets or sets whether <c>exp</c> is mandatory (defaults to <see langword="true"/>).</summary>
   public bool RequireExpiration { get; init; } = true;

   /// <summary>Gets or sets whether a non-empty <c>jti</c> claim is mandatory.</summary>
   public bool RequireTokenId { get; init; }

   /// <summary>Gets or sets whether a non-empty <c>kid</c> footer claim is mandatory (disabling keyless ring fallback).</summary>
   public bool RequireKeyId { get; init; }

   /// <summary>Gets or sets an optional minimum accepted <c>iat</c> timestamp (for global session invalidation).</summary>
   public DateTimeOffset? MinIssuedAtUtc { get; init; }

   /// <summary>Gets or sets allowed clock skew (defaults to 30 seconds).</summary>
   public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(30);

   /// <summary>Gets or sets the maximum accepted token character length (defaults to 16,384).</summary>
   public int MaxTokenLength { get; init; } = 16_384;

   /// <summary>Gets or sets the maximum accepted decoded footer byte length (defaults to 1,024).</summary>
   public int MaxFooterBytes { get; init; } = 1024;

   /// <summary>Gets or sets whether revocation is enforced via <c>ITokenRevocationProvider</c> (defaults to <see langword="true"/>).</summary>
   public bool CheckRevocation { get; init; } = true;
}
