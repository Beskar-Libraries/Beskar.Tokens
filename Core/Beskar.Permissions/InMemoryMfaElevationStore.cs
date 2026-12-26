using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions;

/// <summary>
/// Thread-safe, deterministic in-memory <see cref="IMfaElevationStore"/> with tick-exact expiry,
/// case-sensitive tenant/subject/session isolation, per-tenant eviction fairness, and scoped elevation resolution.
/// </summary>
public sealed class InMemoryMfaElevationStore : IMfaElevationStore
{
   private const int MinPruneThreshold = 64;

   private readonly Lock _gate = new();
   private readonly Dictionary<string, TenantElevationBucket> _tenants = new(StringComparer.Ordinal);
   private readonly TimeProvider _timeProvider;
   private readonly int _maxEntries;
   private readonly int _maxEntriesPerTenant;
   private int _totalCount;
   private int _writesSincePrune;

   /// <summary>Initializes a new <see cref="InMemoryMfaElevationStore"/>.</summary>
   public InMemoryMfaElevationStore(TimeProvider? timeProvider = null, int maxEntries = 100_000)
      : this(timeProvider, maxEntries, maxEntries)
   {
   }

   /// <summary>Initializes a new <see cref="InMemoryMfaElevationStore"/> with explicit global and per-tenant entry bounds.</summary>
   public InMemoryMfaElevationStore(TimeProvider? timeProvider, int maxEntries, int maxEntriesPerTenant)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _maxEntries = Math.Max(64, maxEntries);
      _maxEntriesPerTenant = Math.Clamp(maxEntriesPerTenant, 1, _maxEntries);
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
      ct.ThrowIfCancellationRequested();
      ValidateIdentifier(subjectId, nameof(subjectId));

      if (duration <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(duration), "Elevation duration must be positive.");
      }

      var normalizedSession = string.Empty;

      if (!string.IsNullOrEmpty(sessionId))
      {
         ValidateIdentifier(sessionId, nameof(sessionId));
         normalizedSession = sessionId;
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
      var key = new SubjectElevationKey(normalizedSession, scope.Value);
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
         var isUpdate = _tenants.TryGetValue(tenantKey, out var existingBucket)
            && existingBucket.BySubject.TryGetValue(subjectId, out var existingSubjectGrants)
            && existingSubjectGrants.ContainsKey(key);

         if (!isUpdate)
         {
            _writesSincePrune++;
            var atGlobalCap = _totalCount >= _maxEntries;
            var atTenantCap = existingBucket is not null && existingBucket.Count >= _maxEntriesPerTenant;

            if (atGlobalCap || _writesSincePrune >= Math.Max(MinPruneThreshold, _totalCount))
            {
               PruneExpiredLocked(now);
               _writesSincePrune = 0;
               _tenants.TryGetValue(tenantKey, out existingBucket);
            }
            else if (atTenantCap)
            {
               PruneExpiredInTenantLocked(tenantKey, existingBucket!, now);
               _tenants.TryGetValue(tenantKey, out existingBucket);
            }

            if (existingBucket is not null && existingBucket.Count >= _maxEntriesPerTenant)
            {
               EvictSoonestExpiringInTenantLocked(tenantKey, existingBucket);
               _tenants.TryGetValue(tenantKey, out existingBucket);
            }
            else if (_totalCount >= _maxEntries)
            {
               EvictSoonestExpiringFairLocked(tenantKey);
               _tenants.TryGetValue(tenantKey, out existingBucket);
            }
         }

         if (existingBucket is null)
         {
            existingBucket = new TenantElevationBucket();
            _tenants[tenantKey] = existingBucket;
         }

         if (!existingBucket.BySubject.TryGetValue(subjectId, out var subjectGrants))
         {
            subjectGrants = [];
            existingBucket.BySubject[subjectId] = subjectGrants;
         }

         var existed = subjectGrants.ContainsKey(key);
         subjectGrants[key] = grant;

         if (!existed)
         {
            existingBucket.Count++;
            _totalCount++;
         }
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
      ct.ThrowIfCancellationRequested();

      if (!string.IsNullOrEmpty(sessionId) && string.IsNullOrWhiteSpace(sessionId))
      {
         throw new ArgumentException("Session identifier cannot be whitespace.", nameof(sessionId));
      }

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ValueTask.FromResult<MfaElevationGrant?>(null);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var normalizedSession = string.IsNullOrEmpty(sessionId) ? string.Empty : sessionId;
      var scopeSet = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var now = _timeProvider.GetUtcNow();

      MfaElevationGrant? best = null;

      lock (_gate)
      {
         if (!_tenants.TryGetValue(tenantKey, out var bucket)
            || !bucket.BySubject.TryGetValue(subjectId, out var subjectGrants))
         {
            return ValueTask.FromResult<MfaElevationGrant?>(null);
         }

         List<SubjectElevationKey>? expiredKeys = null;

         foreach (var (key, grant) in subjectGrants)
         {
            if (grant.ExpiresAtUtc <= now)
            {
               expiredKeys ??= new List<SubjectElevationKey>(2);
               expiredKeys.Add(key);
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

         if (expiredKeys is not null)
         {
            for (var i = 0; i < expiredKeys.Count; i++)
            {
               if (subjectGrants.Remove(expiredKeys[i]))
               {
                  bucket.Count--;
                  _totalCount--;
               }
            }

            if (subjectGrants.Count == 0)
            {
               bucket.BySubject.Remove(subjectId);
            }

            if (bucket.Count == 0)
            {
               _tenants.Remove(tenantKey);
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
      ct.ThrowIfCancellationRequested();

      if (!string.IsNullOrEmpty(sessionId) && string.IsNullOrWhiteSpace(sessionId))
      {
         throw new ArgumentException("Session identifier cannot be whitespace.", nameof(sessionId));
      }

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ValueTask.FromResult(false);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var filterSession = !string.IsNullOrEmpty(sessionId);
      var targetSession = filterSession ? sessionId! : string.Empty;
      var removed = false;

      lock (_gate)
      {
         if (!_tenants.TryGetValue(tenantKey, out var bucket)
            || !bucket.BySubject.TryGetValue(subjectId, out var subjectGrants))
         {
            return ValueTask.FromResult(false);
         }

         List<SubjectElevationKey>? toRemove = null;

         foreach (var key in subjectGrants.Keys)
         {
            if (filterSession && !string.Equals(key.SessionId, targetSession, StringComparison.Ordinal))
            {
               continue;
            }

            if (scope.HasValue && !string.Equals(key.ScopeKey, scope.Value.Value, StringComparison.Ordinal))
            {
               continue;
            }

            toRemove ??= new List<SubjectElevationKey>(2);
            toRemove.Add(key);
         }

         if (toRemove is not null)
         {
            for (var i = 0; i < toRemove.Count; i++)
            {
               if (subjectGrants.Remove(toRemove[i]))
               {
                  bucket.Count--;
                  _totalCount--;
                  removed = true;
               }
            }

            if (subjectGrants.Count == 0)
            {
               bucket.BySubject.Remove(subjectId);
            }

            if (bucket.Count == 0)
            {
               _tenants.Remove(tenantKey);
            }
         }
      }

      return ValueTask.FromResult(removed);
   }

   private void PruneExpiredInTenantLocked(string tenantKey, TenantElevationBucket bucket, DateTimeOffset now)
   {
      List<string>? emptySubjects = null;

      foreach (var (subjectId, subjectGrants) in bucket.BySubject)
      {
         List<SubjectElevationKey>? expiredKeys = null;

         foreach (var (key, grant) in subjectGrants)
         {
            if (grant.ExpiresAtUtc <= now)
            {
               expiredKeys ??= new List<SubjectElevationKey>(4);
               expiredKeys.Add(key);
            }
         }

         if (expiredKeys is not null)
         {
            for (var i = 0; i < expiredKeys.Count; i++)
            {
               if (subjectGrants.Remove(expiredKeys[i]))
               {
                  bucket.Count--;
                  _totalCount--;
               }
            }

            if (subjectGrants.Count == 0)
            {
               emptySubjects ??= new List<string>(4);
               emptySubjects.Add(subjectId);
            }
         }
      }

      if (emptySubjects is not null)
      {
         for (var i = 0; i < emptySubjects.Count; i++)
         {
            bucket.BySubject.Remove(emptySubjects[i]);
         }
      }

      if (bucket.Count == 0)
      {
         _tenants.Remove(tenantKey);
      }
   }

   private void PruneExpiredLocked(DateTimeOffset now)
   {
      List<string>? emptyTenants = null;

      foreach (var (tenantKey, bucket) in _tenants)
      {
         List<string>? emptySubjects = null;

         foreach (var (subjectId, subjectGrants) in bucket.BySubject)
         {
            List<SubjectElevationKey>? expiredKeys = null;

            foreach (var (key, grant) in subjectGrants)
            {
               if (grant.ExpiresAtUtc <= now)
               {
                  expiredKeys ??= new List<SubjectElevationKey>(4);
                  expiredKeys.Add(key);
               }
            }

            if (expiredKeys is not null)
            {
               for (var i = 0; i < expiredKeys.Count; i++)
               {
                  if (subjectGrants.Remove(expiredKeys[i]))
                  {
                     bucket.Count--;
                     _totalCount--;
                  }
               }

               if (subjectGrants.Count == 0)
               {
                  emptySubjects ??= new List<string>(4);
                  emptySubjects.Add(subjectId);
               }
            }
         }

         if (emptySubjects is not null)
         {
            for (var i = 0; i < emptySubjects.Count; i++)
            {
               bucket.BySubject.Remove(emptySubjects[i]);
            }
         }

         if (bucket.Count == 0)
         {
            emptyTenants ??= new List<string>(2);
            emptyTenants.Add(tenantKey);
         }
      }

      if (emptyTenants is not null)
      {
         for (var i = 0; i < emptyTenants.Count; i++)
         {
            _tenants.Remove(emptyTenants[i]);
         }
      }
   }

   private void EvictSoonestExpiringFairLocked(string insertingTenantKey)
   {
      string? victimTenantKey = null;
      TenantElevationBucket? victimBucket = null;
      var maxTenantCount = -1;

      foreach (var (tenantKey, bucket) in _tenants)
      {
         if (bucket.Count == 0)
         {
            continue;
         }

         if (bucket.Count > maxTenantCount
            || (bucket.Count == maxTenantCount && string.Equals(tenantKey, insertingTenantKey, StringComparison.Ordinal)))
         {
            maxTenantCount = bucket.Count;
            victimTenantKey = tenantKey;
            victimBucket = bucket;
         }
      }

      if (victimTenantKey is not null && victimBucket is not null)
      {
         EvictSoonestExpiringInTenantLocked(victimTenantKey, victimBucket);
      }
   }

   private void EvictSoonestExpiringInTenantLocked(string tenantKey, TenantElevationBucket bucket)
   {
      var hasVictim = false;
      var victimSubjectId = string.Empty;
      SubjectElevationKey victimKey = default;
      var earliestExpiry = DateTimeOffset.MaxValue;

      foreach (var (subjectId, subjectGrants) in bucket.BySubject)
      {
         foreach (var (key, grant) in subjectGrants)
         {
            if (!hasVictim || grant.ExpiresAtUtc < earliestExpiry)
            {
               victimSubjectId = subjectId;
               victimKey = key;
               earliestExpiry = grant.ExpiresAtUtc;
               hasVictim = true;
            }
         }
      }

      if (hasVictim && bucket.BySubject.TryGetValue(victimSubjectId, out var grants) && grants.Remove(victimKey))
      {
         bucket.Count--;
         _totalCount--;

         if (grants.Count == 0)
         {
            bucket.BySubject.Remove(victimSubjectId);
         }

         if (bucket.Count == 0)
         {
            _tenants.Remove(tenantKey);
         }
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

   private sealed class TenantElevationBucket
   {
      public Dictionary<string, Dictionary<SubjectElevationKey, MfaElevationGrant>> BySubject { get; } = new(StringComparer.Ordinal);

      public int Count { get; set; }
   }

   private readonly record struct SubjectElevationKey(string SessionId, string ScopeKey) : IEquatable<SubjectElevationKey>
   {
      public bool Equals(SubjectElevationKey other)
         => string.Equals(SessionId, other.SessionId, StringComparison.Ordinal)
            && string.Equals(ScopeKey, other.ScopeKey, StringComparison.Ordinal);

      public override int GetHashCode()
         => HashCode.Combine(
            StringComparer.Ordinal.GetHashCode(SessionId),
            StringComparer.Ordinal.GetHashCode(ScopeKey));
   }
}
