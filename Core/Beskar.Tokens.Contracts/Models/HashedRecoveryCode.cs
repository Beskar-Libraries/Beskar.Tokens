namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Storage-safe hashed MFA recovery code with per-code salt, optional rotated pepper key ID, and single-use consumption tracking.
/// </summary>
public sealed record HashedRecoveryCode(
   string CodeId,
   byte[] Salt,
   byte[] Hash,
   bool IsConsumed,
   DateTimeOffset? ConsumedAtUtc,
   string? PepperKeyId = null);
