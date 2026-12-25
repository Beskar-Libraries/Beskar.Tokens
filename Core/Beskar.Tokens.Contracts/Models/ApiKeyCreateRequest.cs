using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Parameters for minting a new prefixed API key.
/// </summary>
public sealed class ApiKeyCreateRequest
{
   /// <summary>Gets or sets the owning user or service account identifier.</summary>
   public required string OwnerId { get; init; }

   /// <summary>Gets or sets an optional tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets or sets a human-readable key label.</summary>
   public string Name { get; init; } = string.Empty;

   /// <summary>Gets or sets the deployment environment segment (defaults to <see cref="ApiKeyEnvironment.Live"/>).</summary>
   public ApiKeyEnvironment Environment { get; init; } = ApiKeyEnvironment.Live;

   /// <summary>Gets or sets a custom environment label when <see cref="Environment"/> is <see cref="ApiKeyEnvironment.Custom"/>.</summary>
   public string? CustomEnvironmentLabel { get; init; }

   /// <summary>Gets or sets an optional prefix override (defaults to service prefix, such as <c>bsk</c>).</summary>
   public string? Prefix { get; init; }

   /// <summary>Gets or sets granted permission scopes.</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets or sets an optional compact or hex compiled permission mask string bound to this key.</summary>
   public string? PermissionMask { get; init; }

   /// <summary>Gets or sets an optional UTC expiration timestamp.</summary>
   public DateTimeOffset? ExpiresAtUtc { get; init; }

   /// <summary>Gets or sets optional allowed IP addresses or CIDR ranges (IPv4 or IPv6).</summary>
   public string[] AllowedCidrs { get; init; } = [];

   /// <summary>Gets or sets optional allowed HTTP origins.</summary>
   public string[] AllowedOrigins { get; init; } = [];

   /// <summary>Gets or sets optional non-sensitive metadata claims.</summary>
   public TokenClaim[] Metadata { get; init; } = [];
}
