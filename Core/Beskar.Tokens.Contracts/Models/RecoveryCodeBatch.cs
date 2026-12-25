namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Batch of newly generated MFA recovery codes. <see cref="PlaintextCodes"/> are shown once to the user and never stored.
/// </summary>
public readonly record struct RecoveryCodeBatch(
   string[] PlaintextCodes,
   HashedRecoveryCode[] HashedCodes);
