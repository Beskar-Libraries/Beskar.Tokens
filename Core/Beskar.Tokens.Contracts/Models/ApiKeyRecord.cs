using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Storage-safe representation of an issued API key. Never contains the plaintext secret.
/// </summary>
public sealed record ApiKeyRecord
{
   /// <summary>Gets the non-secret public lookup identifier embedded in the API key.</summary>
   public required string PublicId { get; init; }

   /// <summary>Gets the canonical key prefix (for example, <c>bsk</c>).</summary>
   public required string Prefix { get; init; }

   /// <summary>Gets the environment label segment (for example, <c>live</c>).</summary>
   public required string EnvironmentSegment { get; init; }

   /// <summary>Gets the classified environment.</summary>
   public ApiKeyEnvironment Environment { get; init; }

   /// <summary>Gets the 32-byte keyed HMAC-SHA256 hash binding prefix, environment, public ID, salt, and secret.</summary>
   public required byte[] SecretHash { get; init; }

   /// <summary>Gets the per-key 16-byte random cryptographic salt.</summary>
   public required byte[] Salt { get; init; }

   /// <summary>Gets the identifier of the server pepper key used to compute <see cref="SecretHash"/>.</summary>
   public required string PepperKeyId { get; init; }

   /// <summary>Gets the owning user or service identifier.</summary>
   public required string OwnerId { get; init; }

   /// <summary>Gets the optional tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets the human-readable key name.</summary>
   public string Name { get; init; } = string.Empty;

   /// <summary>Gets the granted scopes.</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets the optional compact or hex compiled permission mask.</summary>
   public string? PermissionMask { get; init; }

   /// <summary>Gets the allowed IP or CIDR ranges.</summary>
   public string[] AllowedCidrs { get; init; } = [];

   /// <summary>Gets the allowed origins.</summary>
   public string[] AllowedOrigins { get; init; } = [];

   /// <summary>Gets the optional metadata claims.</summary>
   public TokenClaim[] Metadata { get; init; } = [];

   /// <summary>Gets the UTC creation timestamp.</summary>
   public DateTimeOffset CreatedAtUtc { get; init; }

   /// <summary>Gets the optional UTC expiration timestamp.</summary>
   public DateTimeOffset? ExpiresAtUtc { get; init; }

   /// <summary>Gets the UTC revocation timestamp when revoked.</summary>
   public DateTimeOffset? RevokedAtUtc { get; init; }

   /// <summary>Gets the last recorded UTC usage timestamp.</summary>
   public DateTimeOffset? LastUsedAtUtc { get; init; }

   /// <summary>Gets the current lifecycle status.</summary>
   public ApiKeyStatus Status { get; init; } = ApiKeyStatus.Active;

   /// <summary>Gets the predecessor public key ID when minted via key rotation.</summary>
   public string? ParentPublicId { get; init; }
}
