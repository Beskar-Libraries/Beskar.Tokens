using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Parameters for issuing a PASETO v3 or v4 token (local encrypted or public signed).
/// </summary>
public sealed class PasetoIssueRequest
{
   /// <summary>Gets or sets the PASETO version (defaults to <see cref="PasetoVersion.V4"/>).</summary>
   public PasetoVersion Version { get; init; } = PasetoVersion.V4;

   /// <summary>Gets or sets the PASETO purpose (defaults to <see cref="PasetoPurpose.Local"/>).</summary>
   public PasetoPurpose Purpose { get; init; } = PasetoPurpose.Local;

   /// <summary>Gets or sets an optional explicit key identifier embedded in the structured footer (<c>kid</c>).</summary>
   public string? KeyId { get; init; }

   /// <summary>Gets or sets the subject (<c>sub</c>).</summary>
   public required string Subject { get; init; }

   /// <summary>Gets or sets the issuer (<c>iss</c>).</summary>
   public string? Issuer { get; init; }

   /// <summary>Gets or sets the audience (<c>aud</c>).</summary>
   public string? Audience { get; init; }

   /// <summary>Gets or sets an optional explicit token identifier (<c>jti</c>). Auto-generated when omitted.</summary>
   public string? TokenId { get; init; }

   /// <summary>Gets or sets an optional tenant identifier (<c>tid</c>).</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets or sets the token lifetime relative to issue time (defaults to 15 minutes).</summary>
   public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets an optional not-before timestamp (<c>nbf</c>).</summary>
   public DateTimeOffset? NotBeforeUtc { get; init; }

   /// <summary>Gets or sets an optional authentication timestamp (<c>auth_time</c>) for MFA step-up checks.</summary>
   public DateTimeOffset? AuthTimeUtc { get; init; }

   /// <summary>Gets or sets granted scopes.</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets or sets assigned roles.</summary>
   public string[] Roles { get; init; } = [];

   /// <summary>Gets or sets an optional compact compiled permission bitmask (<c>prm</c>).</summary>
   public string? PermissionMask { get; init; }

   /// <summary>Gets or sets optional authentication method references (<c>amr</c>, such as <c>"pwd"</c>, <c>"mfa"</c>, <c>"otp"</c>).</summary>
   public string[] AuthMethods { get; init; } = [];

   /// <summary>Gets or sets optional custom scalar claims.</summary>
   public TokenClaim[] CustomClaims { get; init; } = [];

   /// <summary>Gets or sets optional raw UTF-8 implicit assertion bytes bound cryptographically without appearing in the token.</summary>
   public ReadOnlyMemory<byte> ImplicitAssertion { get; init; }

   /// <summary>Gets or sets whether to include the resolved key identifier in the JSON footer (defaults to <see langword="true"/>).</summary>
   public bool EmbedKeyIdInFooter { get; init; } = true;
}
