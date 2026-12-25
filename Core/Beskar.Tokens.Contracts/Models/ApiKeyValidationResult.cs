namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Verified outcome returned when an API key passes syntax, CRC-32, constant-time hash, revocation, scope, and boundary checks.
/// </summary>
public readonly record struct ApiKeyValidationResult(
   ApiKeyRecord Record,
   bool IsInRotationGracePeriod,
   TimeSpan? RemainingLifetime);
