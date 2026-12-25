using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions;

/// <summary>
/// Thread-safe, deterministic in-memory <see cref="IMfaElevationStore"/> with tick-exact expiry,
/// case-sensitive tenant/subject/session isolation, and scoped elevation resolution.
/// </summary>
public sealed class InMemoryMfaElevationStore : IMfaElevationStore
{
   private readonly Lock _gate = new();
   private readonly Dictionary<ElevationKey, MfaElevationGrant> _grants = new();
   private readonly TimeProvider _timeProvider;
   private readonly int _maxEntries;

   /// <summary>Initializes a new <see cref="InMemoryMfaElevationStore"/>.</summary>
   public InMemoryMfaElevationStore(TimeProvider? timeProvider = null, int maxEntries = 100_000)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _maxEntries = Math.Max(64, maxEntries);
   }

   /// <inheritdoc />
   public ValueTask<MfaElevationGrant> GrantElevationAsync(
      string subjectId,
      TimeSpan duration,
      string? tenantId = null,
      string? sessionId = null,
      PermissionScope scope = default,
      string? method = null,
      CancellationToken ct = default)
   {
      ValidateIdentifier(subjectId, nameof(subjectId));

      if (duration <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(duration), "Elevation duration must be positive.");
      }

      var normalizedSession = string.IsNullOrWhiteSpace(sessionId) ? string.Empty : sessionId;

      if (normalizedSession.Length > 0)
      {
         ValidateIdentifier(normalizedSession, nameof(sessionId));
      }

      var tenantKey = NormalizeTenant(tenantId);

      if (tenantKey.Length > 0)
      {
         ValidateIdentifier(tenantKey, nameof(tenantId));
      }

      var resolvedMethod = string.IsNullOrWhiteSpace(method) ? "mfa" : method.Trim();
      ValidateMethod(resolvedMethod);

      var now = _timeProvider.GetUtcNow();
      var expiresAt = duration > DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now.Add(duration);
      var key = new ElevationKey(tenantKey, subjectId, normalizedSession, scope.Value);
      var grant = new MfaElevationGrant(
         subjectId,
         string.IsNullOrEmpty(tenantKey) ? null : tenantKey,
         string.IsNullOrEmpty(normalizedSession) ? null : normalizedSession,
         scope,
         now,
         expiresAt,
         resolvedMethod);

      lock (_gate)
      {
         PruneExpiredLocked(now, force: _grants.Count >= _maxEntries);

         if (_grants.Count >= _maxEntries && !_grants.ContainsKey(key))
         {
            EvictSoonestExpiringLocked();
         }

         _grants[key] = grant;
      }

      return ValueTask.FromResult(grant);
   }

   /// <inheritdoc />
   public ValueTask<MfaElevationGrant?> GetActiveElevationAsync(
      string subjectId,
      string? tenantId = null,
      string? sessionId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ValueTask.FromResult<MfaElevationGrant?>(null);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var normalizedSession = string.IsNullOrWhiteSpace(sessionId) ? string.Empty : sessionId;
      var scopeSet = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var now = _timeProvider.GetUtcNow();

      MfaElevationGrant? best = null;

      lock (_gate)
      {
         foreach (var (key, grant) in _grants)
         {
            if (grant.ExpiresAtUtc <= now)
            {
               continue;
            }

            if (!string.Equals(key.TenantId, tenantKey, StringComparison.Ordinal)
               || !string.Equals(key.SubjectId, subjectId, StringComparison.Ordinal))
            {
               continue;
            }

            if (!string.IsNullOrEmpty(key.SessionId)
               && !string.Equals(key.SessionId, normalizedSession, StringComparison.Ordinal))
            {
               continue;
            }

            if (!scopeSet.Contains(key.ScopeKey))
            {
               continue;
            }

            if (best is null
               || grant.VerifiedAtUtc > best.VerifiedAtUtc
               || (grant.VerifiedAtUtc == best.VerifiedAtUtc && grant.ExpiresAtUtc > best.ExpiresAtUtc))
            {
               best = grant;
            }
         }
      }

      return ValueTask.FromResult(best);
   }

   /// <inheritdoc />
   public ValueTask<bool> RevokeElevationAsync(
      string subjectId,
      string? tenantId = null,
      string? sessionId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ValueTask.FromResult(false);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var filterSession = !string.IsNullOrWhiteSpace(sessionId);
      var targetSession = filterSession ? sessionId! : string.Empty;
      var removed = false;

      lock (_gate)
      {
         List<ElevationKey>? toRemove = null;

         foreach (var key in _grants.Keys)
         {
            if (!string.Equals(key.TenantId, tenantKey, StringComparison.Ordinal)
               || !string.Equals(key.SubjectId, subjectId, StringComparison.Ordinal))
            {
               continue;
            }

            if (filterSession && !string.Equals(key.SessionId, targetSession, StringComparison.Ordinal))
            {
               continue;
            }

            if (scope.HasValue && !string.Equals(key.ScopeKey, scope.Value.Value, StringComparison.Ordinal))
            {
               continue;
            }

            toRemove ??= new List<ElevationKey>(2);
            toRemove.Add(key);
         }

         if (toRemove is not null)
         {
            for (var i = 0; i < toRemove.Count; i++)
            {
               removed |= _grants.Remove(toRemove[i]);
            }
         }
      }

      return ValueTask.FromResult(removed);
   }

   private void PruneExpiredLocked(DateTimeOffset now, bool force = false)
   {
      if (!force && _grants.Count < 64)
      {
         return;
      }

      List<ElevationKey>? expired = null;

      foreach (var (key, grant) in _grants)
      {
         if (grant.ExpiresAtUtc <= now)
         {
            expired ??= new List<ElevationKey>(8);
            expired.Add(key);
         }
      }

      if (expired is not null)
      {
         for (var i = 0; i < expired.Count; i++)
         {
            _grants.Remove(expired[i]);
         }
      }
   }

   private void EvictSoonestExpiringLocked()
   {
      var hasVictim = false;
      ElevationKey victimKey = default;
      var earliestExpiry = DateTimeOffset.MaxValue;

      foreach (var (key, grant) in _grants)
      {
         if (!hasVictim || grant.ExpiresAtUtc < earliestExpiry)
         {
            victimKey = key;
            earliestExpiry = grant.ExpiresAtUtc;
            hasVictim = true;
         }
      }

      if (hasVictim)
      {
         _grants.Remove(victimKey);
      }
   }

   private static HashSet<string> BuildEffectiveScopeSet(ReadOnlySpan<PermissionScope> scopeHierarchy)
   {
      var set = new HashSet<string>(StringComparer.Ordinal)
      {
         PermissionScope.Global.Value
      };

      for (var i = 0; i < scopeHierarchy.Length; i++)
      {
         set.Add(scopeHierarchy[i].Value);
      }

      return set;
   }

   private static string NormalizeTenant(string? tenantId)
      => string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;

   private static void ValidateIdentifier(string value, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);

      if (value.Length > 128)
      {
         throw new ArgumentException("Identifier exceeds 128 characters.", paramName);
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            throw new ArgumentException("Identifier cannot contain control characters.", paramName);
         }
      }
   }

   private static void ValidateMethod(string value)
   {
      if (value.Length > 64)
      {
         throw new ArgumentException("MFA method name exceeds 64 characters.", "method");
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            throw new ArgumentException("MFA method name cannot contain control characters.", "method");
         }
      }
   }

   private readonly record struct ElevationKey(string TenantId, string SubjectId, string SessionId, string ScopeKey) : IEquatable<ElevationKey>
   {
      public bool Equals(ElevationKey other)
         => string.Equals(TenantId, other.TenantId, StringComparison.Ordinal)
            && string.Equals(SubjectId, other.SubjectId, StringComparison.Ordinal)
            && string.Equals(SessionId, other.SessionId, StringComparison.Ordinal)
            && string.Equals(ScopeKey, other.ScopeKey, StringComparison.Ordinal);

      public override int GetHashCode()
         => HashCode.Combine(
            StringComparer.Ordinal.GetHashCode(TenantId),
            StringComparer.Ordinal.GetHashCode(SubjectId),
            StringComparer.Ordinal.GetHashCode(SessionId),
            StringComparer.Ordinal.GetHashCode(ScopeKey));
   }
}
