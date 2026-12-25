namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Verified TOTP match details including the matched time step and drift offset.
/// </summary>
public readonly record struct TotpVerificationResult(
   long MatchedTimeStep,
   int StepOffset,
   DateTimeOffset VerifiedAtUtc);
