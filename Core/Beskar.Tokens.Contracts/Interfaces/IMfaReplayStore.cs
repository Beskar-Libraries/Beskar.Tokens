namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Tracks consumed TOTP time steps per subject (preventing code replay and backward step reuse) and brute-force lockout counters.
/// </summary>
public interface IMfaReplayStore
{
   /// <summary>Returns <see langword="true"/> when <paramref name="subjectKey"/> is currently locked out at <paramref name="nowUtc"/>.</summary>
   public bool IsLockedOut(string subjectKey, DateTimeOffset nowUtc, out DateTimeOffset? lockoutUntilUtc);

   /// <summary>
   /// Atomically checks that <paramref name="timeStep"/> is strictly greater than any previously accepted time step for
   /// <paramref name="subjectKey"/> and records it. Returns <see langword="false"/> on replay.
   /// </summary>
   public bool TryConsumeTimeStep(string subjectKey, long timeStep, DateTimeOffset expiresAtUtc);

   /// <summary>Records a failed MFA attempt and returns whether the subject has crossed the lockout threshold.</summary>
   public bool RecordFailure(string subjectKey, int maxFailedAttempts, TimeSpan lockoutDuration, DateTimeOffset nowUtc);

   /// <summary>Clears accumulated failure counters after a successful verification.</summary>
   public void ResetFailures(string subjectKey);

   /// <summary>
   /// Atomically verifies that <paramref name="subjectKey"/> is not locked out at <paramref name="nowUtc"/> and clears failure counters.
   /// Returns <see langword="false"/> if the subject is locked out or fail-closed capacity protection is active.
   /// </summary>
   public bool TryResetFailuresIfNotLockedOut(string subjectKey, DateTimeOffset nowUtc)
   {
      if (IsLockedOut(subjectKey, nowUtc, out _))
      {
         return false;
      }

      ResetFailures(subjectKey);
      return true;
   }
}
