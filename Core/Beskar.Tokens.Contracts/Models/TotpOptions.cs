using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Configuration for RFC 6238 TOTP / RFC 4226 HOTP generation, replay protection, and brute-force lockout.
/// </summary>
public sealed class TotpOptions
{
   /// <summary>Gets or sets the OTP digit count (6 or 8, defaults to 6).</summary>
   public int Digits { get; init; } = 6;

   /// <summary>Gets or sets the time-step period in seconds (defaults to 30).</summary>
   public int PeriodSeconds { get; init; } = 30;

   /// <summary>Gets or sets the HMAC hash algorithm (defaults to <see cref="TotpHashAlgorithm.Sha1"/>).</summary>
   public TotpHashAlgorithm Algorithm { get; init; } = TotpHashAlgorithm.Sha1;

   /// <summary>Gets or sets how many previous time steps are accepted for clock drift (defaults to 1).</summary>
   public int AllowedBackwardSteps { get; init; } = 1;

   /// <summary>Gets or sets how many future time steps are accepted for clock drift (defaults to 1).</summary>
   public int AllowedForwardSteps { get; init; } = 1;

   /// <summary>Gets or sets the default byte length for newly enrolled TOTP secrets (defaults to 20 bytes / 160 bits).</summary>
   public int SecretByteLength { get; init; } = 20;

   /// <summary>Gets or sets the maximum consecutive failed MFA attempts before lockout (defaults to 5).</summary>
   public int MaxFailedAttempts { get; init; } = 5;

   /// <summary>Gets or sets how long a subject stays locked out after reaching <see cref="MaxFailedAttempts"/> (defaults to 15 minutes).</summary>
   public TimeSpan LockoutDuration { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets whether single-use TOTP time-step replay tracking is enforced when a replay store is configured (defaults to <see langword="true"/>).</summary>
   public bool EnforceReplayProtection { get; init; } = true;
}
