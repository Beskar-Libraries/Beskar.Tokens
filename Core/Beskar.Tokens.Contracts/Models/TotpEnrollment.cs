using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Enrollment artifact containing a newly generated RFC 4648 Base32 secret and standards-compliant <c>otpauth://</c> URI.
/// </summary>
public readonly record struct TotpEnrollment(
   string SecretBase32,
   string OtpAuthUri,
   TotpHashAlgorithm Algorithm,
   int Digits,
   int PeriodSeconds);
