using System.Collections.Concurrent;
using Beskar.Tokens.Contracts.Interfaces;

namespace Beskar.Tokens.Stores;

/// <summary>
/// Thread-safe, strictly memory-bounded MFA replay and brute-force lockout store enforcing monotonic TOTP time steps
/// and fail-closed capacity bounds without TOCTOU deletion races.
/// </summary>
public sealed class InMemoryMfaReplayStore : IMfaReplayStore
{
   private readonly ConcurrentDictionary<string, MfaSubjectState> _states = new(StringComparer.Ordinal);
   private readonly Lock _gate = new();
   private readonly TimeProvider _timeProvider;
   private readonly int _maxSubjects;
   private readonly bool _failClosedOnActiveEviction;
   private long _activeEvictionWatermarkTicks;

   /// <summary>Initializes a new <see cref="InMemoryMfaReplayStore"/>.</summary>
   public InMemoryMfaReplayStore(
      TimeProvider? timeProvider = null,
      int maxSubjects = 100_000,
      bool failClosedOnActiveEviction = true)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _maxSubjects = Math.Max(64, maxSubjects);
      _failClosedOnActiveEviction = failClosedOnActiveEviction;
   }

   /// <summary>Gets the current number of tracked MFA subjects.</summary>
   public int Count => _states.Count;

   /// <inheritdoc />
   public bool IsLockedOut(string subjectKey, DateTimeOffset nowUtc, out DateTimeOffset? lockoutUntilUtc)
   {
      lockoutUntilUtc = null;

      if (string.IsNullOrWhiteSpace(subjectKey))
      {
         return false;
      }

      var nowTicks = nowUtc.UtcTicks;

      lock (_gate)
      {
         if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
         {
            lockoutUntilUtc = new DateTimeOffset(_activeEvictionWatermarkTicks, TimeSpan.Zero);
            return true;
         }

         if (!_states.TryGetValue(subjectKey, out var state))
         {
            return false;
         }

         if (state.LockoutUntilTicks > nowTicks)
         {
            lockoutUntilUtc = new DateTimeOffset(state.LockoutUntilTicks, TimeSpan.Zero);
            return true;
         }

         if (state.LockoutUntilTicks > 0 && state.LockoutUntilTicks <= nowTicks)
         {
            state.LockoutUntilTicks = 0;
            state.FailedAttempts = 0;
         }

         return false;
      }
   }

   /// <inheritdoc />
   public bool TryConsumeTimeStep(string subjectKey, long timeStep, DateTimeOffset expiresAtUtc)
   {
      if (string.IsNullOrWhiteSpace(subjectKey))
      {
         return false;
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var expTicks = expiresAtUtc.UtcTicks;

      if (expTicks <= nowTicks)
      {
         return false;
      }

      lock (_gate)
      {
         if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
         {
            return false;
         }

         if (!_states.TryGetValue(subjectKey, out var state))
         {
            if (_states.Count >= _maxSubjects)
            {
               EvictUnderLock(nowTicks);

               if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
               {
                  return false;
               }
            }

            state = new MfaSubjectState(lastTimeStep: long.MinValue);
            _states[subjectKey] = state;
         }

         if (state.LockoutUntilTicks > nowTicks)
         {
            return false;
         }

         if (state.LastTimeStep != long.MinValue && state.LastTimeStepExpiresAtTicks <= nowTicks)
         {
            state.LastTimeStep = long.MinValue;
            state.LastTimeStepExpiresAtTicks = 0;
         }

         if (state.ExpiresAtTicks > 0 && state.ExpiresAtTicks <= nowTicks)
         {
            state.ExpiresAtTicks = 0;
            state.FailedAttempts = 0;
            state.LockoutUntilTicks = 0;
         }

         if (timeStep <= state.LastTimeStep)
         {
            return false;
         }

         state.LastTimeStep = timeStep;
         state.LastTimeStepExpiresAtTicks = Math.Max(state.LastTimeStepExpiresAtTicks, expTicks);
         state.ExpiresAtTicks = Math.Max(state.ExpiresAtTicks, expTicks);
         state.FailedAttempts = 0;
         state.FailureWindowExpiresAtTicks = 0;
         state.LockoutUntilTicks = 0;
         return true;
      }
   }

   /// <inheritdoc />
   public bool RecordFailure(string subjectKey, int maxFailedAttempts, TimeSpan lockoutDuration, DateTimeOffset nowUtc)
   {
      if (string.IsNullOrWhiteSpace(subjectKey))
      {
         return false;
      }

      var nowTicks = nowUtc.UtcTicks;

      lock (_gate)
      {
         if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
         {
            return true;
         }

         if (!_states.TryGetValue(subjectKey, out var state))
         {
            if (_states.Count >= _maxSubjects)
            {
               EvictUnderLock(nowTicks);

               if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
               {
                  return true;
               }
            }

            state = new MfaSubjectState(lastTimeStep: long.MinValue);
            _states[subjectKey] = state;
         }

         if ((state.LockoutUntilTicks > 0 && state.LockoutUntilTicks <= nowTicks)
            || (state.LockoutUntilTicks == 0 && state.FailureWindowExpiresAtTicks > 0 && state.FailureWindowExpiresAtTicks <= nowTicks))
         {
            state.LockoutUntilTicks = 0;
            state.FailedAttempts = 0;
            state.FailureWindowExpiresAtTicks = 0;
         }

         state.FailedAttempts++;

         var retentionDuration = lockoutDuration > TimeSpan.Zero ? lockoutDuration : TimeSpan.FromMinutes(15);
         var expiry = retentionDuration > DateTimeOffset.MaxValue - nowUtc
            ? DateTimeOffset.MaxValue.UtcTicks
            : nowUtc.Add(retentionDuration).UtcTicks;
         state.FailureWindowExpiresAtTicks = expiry;
         state.ExpiresAtTicks = Math.Max(state.LastTimeStepExpiresAtTicks, expiry);

         if (maxFailedAttempts > 0 && lockoutDuration > TimeSpan.Zero && state.FailedAttempts >= maxFailedAttempts)
         {
            var nextLockoutTicks = lockoutDuration > DateTimeOffset.MaxValue - nowUtc
               ? DateTimeOffset.MaxValue.UtcTicks
               : nowUtc.Add(lockoutDuration).UtcTicks;
            state.LockoutUntilTicks = Math.Max(state.LockoutUntilTicks, nextLockoutTicks);
            return true;
         }

         return false;
      }
   }

   /// <inheritdoc />
   public void ResetFailures(string subjectKey)
   {
      if (string.IsNullOrWhiteSpace(subjectKey))
      {
         return;
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      lock (_gate)
      {
         if (_states.TryGetValue(subjectKey, out var state) && state.LockoutUntilTicks <= nowTicks)
         {
            state.FailedAttempts = 0;
            state.FailureWindowExpiresAtTicks = 0;
            state.LockoutUntilTicks = 0;
         }
      }
   }

   /// <inheritdoc />
   public bool TryResetFailuresIfNotLockedOut(string subjectKey, DateTimeOffset nowUtc)
   {
      if (string.IsNullOrWhiteSpace(subjectKey))
      {
         return true;
      }

      var nowTicks = nowUtc.UtcTicks;

      lock (_gate)
      {
         if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
         {
            return false;
         }

         if (_states.TryGetValue(subjectKey, out var state))
         {
            if (state.LockoutUntilTicks > nowTicks)
            {
               return false;
            }

            state.FailedAttempts = 0;
            state.FailureWindowExpiresAtTicks = 0;
            state.LockoutUntilTicks = 0;
         }

         return true;
      }
   }

   private void EvictUnderLock(long nowTicks)
   {
      foreach (var pair in _states)
      {
         if (pair.Value.ExpiresAtTicks <= nowTicks && pair.Value.LockoutUntilTicks <= nowTicks)
         {
            _states.TryRemove(pair.Key, out _);
         }
      }

      if (_states.Count < _maxSubjects)
      {
         return;
      }

      var target = Math.Max(1, _maxSubjects / 8);
      var snapshot = new List<KeyValuePair<string, MfaSubjectState>>(_states.Count);

      foreach (var pair in _states)
      {
         snapshot.Add(pair);
      }

      snapshot.Sort(static (a, b) => a.Value.ExpiresAtTicks.CompareTo(b.Value.ExpiresAtTicks));

      var evicted = 0;

      for (var i = 0; i < snapshot.Count && evicted < target; i++)
      {
         if (_states.TryRemove(snapshot[i].Key, out var evictedState))
         {
            evicted++;

            var activeUntil = Math.Max(evictedState.ExpiresAtTicks, evictedState.LockoutUntilTicks);

            if (activeUntil > _activeEvictionWatermarkTicks)
            {
               _activeEvictionWatermarkTicks = activeUntil;
            }
         }
      }
   }

   private sealed class MfaSubjectState(long lastTimeStep)
   {
      public long LastTimeStep { get; set; } = lastTimeStep;

      public long LastTimeStepExpiresAtTicks { get; set; }

      public int FailedAttempts { get; set; }

      public long FailureWindowExpiresAtTicks { get; set; }

      public long LockoutUntilTicks { get; set; }

      public long ExpiresAtTicks { get; set; }
   }
}
