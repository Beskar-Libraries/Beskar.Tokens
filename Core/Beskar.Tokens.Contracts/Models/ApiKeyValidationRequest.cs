using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Contextual parameters enforced while validating a prefixed API key.
/// </summary>
public sealed class ApiKeyValidationRequest
{
   /// <summary>Gets or sets an optional expected prefix override.</summary>
   public string? ExpectedPrefix { get; init; }

   /// <summary>Gets or sets an optional required environment (for example, reject <c>test</c> keys in production).</summary>
   public ApiKeyEnvironment? ExpectedEnvironment { get; init; }

   /// <summary>Gets or sets an optional required custom environment label when validating <see cref="ApiKeyEnvironment.Custom"/> keys.</summary>
   public string? ExpectedCustomEnvironmentLabel { get; init; }

   /// <summary>Gets or sets scopes that must all be present on the API key.</summary>
   public string[] RequiredScopes { get; init; } = [];

   /// <summary>Gets or sets the caller's remote IP address string for CIDR allow-list enforcement.</summary>
   public string? RemoteIpAddress { get; init; }

   /// <summary>Gets or sets the caller's HTTP Origin header value for origin allow-list enforcement.</summary>
   public string? Origin { get; init; }

   /// <summary>Gets or sets whether to update <see cref="ApiKeyRecord.LastUsedAtUtc"/> when throttled interval elapses.</summary>
   public bool UpdateLastUsed { get; init; } = true;
}
