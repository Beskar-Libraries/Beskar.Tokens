using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions;

/// <summary>
/// Thread-safe, tenant-isolated in-memory <see cref="ISubjectPermissionOverrideStore{TMask}"/> holding
/// per-subject and per-group runtime permission bitmask grants and explicit denies across scopes with optional JIT expiration.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public sealed class InMemorySubjectPermissionOverrideStore<TMask> : ISubjectPermissionOverrideStore<TMask>, IPermissionGroupDeletionHandler
   where TMask : struct, IPermissionMask<TMask>
{
   private const int MinPruneThreshold = 64;

   private readonly Lock _gate = new();
   private readonly TimeProvider _timeProvider;
   private readonly Dictionary<OverrideKey, OverrideEntry> _entries = [];
   private int _timedEntryCount;
   private int _nextPruneThreshold = MinPruneThreshold;
   private long _revision;

   /// <summary>Initializes a new <see cref="InMemorySubjectPermissionOverrideStore{TMask}"/>.</summary>
   public InMemorySubjectPermissionOverrideStore(TimeProvider? timeProvider = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public long Revision => Volatile.Read(ref _revision);

   /// <inheritdoc />
   public ValueTask SetSubjectOverrideAsync(
      string subjectId,
      TMask additionalGrants,
      TMask explicitDenies = default,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      string? reason = null,
      CancellationToken ct = default)
      => SetOverrideCore(PermissionPrincipalKind.Subject, subjectId, additionalGrants, explicitDenies, tenantId, scope, expiresAtUtc, reason, ct);

   /// <inheritdoc />
   public ValueTask<bool> RemoveSubjectOverrideAsync(
      string subjectId,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RemoveOverrideCore(PermissionPrincipalKind.Subject, subjectId, tenantId, scope, ct);

   /// <inheritdoc />
   public ValueTask SetGroupOverrideAsync(
      string groupId,
      TMask additionalGrants,
      TMask explicitDenies = default,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      string? reason = null,
      CancellationToken ct = default)
      => SetOverrideCore(PermissionPrincipalKind.Group, groupId, additionalGrants, explicitDenies, tenantId, scope, expiresAtUtc, reason, ct);

   /// <inheritdoc />
   public ValueTask<bool> RemoveGroupOverrideAsync(
      string groupId,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RemoveOverrideCore(PermissionPrincipalKind.Group, groupId, tenantId, scope, ct);

   /// <inheritdoc />
   public ValueTask<int> RemoveAllGroupOverridesAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(groupId))
      {
         return ValueTask.FromResult(0);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var removedCount = 0;

      lock (_gate)
      {
         List<OverrideKey>? toRemove = null;

         foreach (var pair in _entries)
         {
            var key = pair.Key;

            if (key.Kind == PermissionPrincipalKind.Group
               && string.Equals(key.TenantKey, tenantKey, StringComparison.Ordinal)
               && string.Equals(key.PrincipalId, groupId, StringComparison.Ordinal))
            {
               toRemove ??= new List<OverrideKey>(4);
               toRemove.Add(key);
            }
         }

         if (toRemove is not null)
         {
            for (var i = 0; i < toRemove.Count; i++)
            {
               if (_entries.Remove(toRemove[i], out var removedEntry))
               {
                  removedCount++;

                  if (removedEntry.ExpiresAtUtc.HasValue)
                  {
                     _timedEntryCount--;
                  }
               }
            }
         }
      }

      if (removedCount > 0)
      {
         Interlocked.Increment(ref _revision);
      }

      return ValueTask.FromResult(removedCount);
   }

   /// <inheritdoc />
   ValueTask<int> IPermissionGroupDeletionHandler.OnGroupDeletedAsync(string groupId, string? tenantId, CancellationToken ct)
      => RemoveAllGroupOverridesAsync(groupId, tenantId, ct);

   /// <inheritdoc />
   public ValueTask<PermissionOverrideResolution<TMask>> ResolveOverridesAsync(
      string subjectId,
      ReadOnlyMemory<string> groupIds,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(subjectId) && groupIds.IsEmpty)
      {
         return ValueTask.FromResult(PermissionOverrideResolution<TMask>.Empty);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var scopes = BuildEffectiveScopeList(scopeHierarchy.Span);
      var groups = groupIds.Span;
      var now = _timeProvider.GetUtcNow();

      var combinedGrants = TMask.Empty;
      var combinedDenies = TMask.Empty;

      lock (_gate)
      {
         if (!string.IsNullOrWhiteSpace(subjectId))
         {
            for (var s = 0; s < scopes.Count; s++)
            {
               var key = new OverrideKey(tenantKey, PermissionPrincipalKind.Subject, subjectId, scopes[s]);

               if (_entries.TryGetValue(key, out var entry))
               {
                  if (entry.ExpiresAtUtc.HasValue && entry.ExpiresAtUtc.Value <= now)
                  {
                     _entries.Remove(key);
                     _timedEntryCount--;
                     continue;
                  }

                  combinedGrants = combinedGrants.Union(entry.AdditionalGrants);
                  combinedDenies = combinedDenies.Union(entry.ExplicitDenies);
               }
            }
         }

         for (var g = 0; g < groups.Length; g++)
         {
            var groupId = groups[g];

            if (string.IsNullOrWhiteSpace(groupId))
            {
               continue;
            }

            for (var s = 0; s < scopes.Count; s++)
            {
               var key = new OverrideKey(tenantKey, PermissionPrincipalKind.Group, groupId, scopes[s]);

               if (_entries.TryGetValue(key, out var entry))
               {
                  if (entry.ExpiresAtUtc.HasValue && entry.ExpiresAtUtc.Value <= now)
                  {
                     _entries.Remove(key);
                     _timedEntryCount--;
                     continue;
                  }

                  combinedGrants = combinedGrants.Union(entry.AdditionalGrants);
                  combinedDenies = combinedDenies.Union(entry.ExplicitDenies);
               }
            }
         }
      }

      return ValueTask.FromResult(new PermissionOverrideResolution<TMask>(combinedGrants, combinedDenies));
   }

   private ValueTask SetOverrideCore(
      PermissionPrincipalKind kind,
      string principalId,
      TMask additionalGrants,
      TMask explicitDenies,
      string? tenantId,
      PermissionScope scope,
      DateTimeOffset? expiresAtUtc,
      string? reason,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();
      ValidateIdentifier(principalId, nameof(principalId));

      var tenantKey = NormalizeTenant(tenantId);

      if (tenantKey.Length > 0)
      {
         ValidateIdentifier(tenantKey, nameof(tenantId));
      }

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Permission override expiry must be in the future.");
      }

      var key = new OverrideKey(tenantKey, kind, principalId, scope.Value);

      lock (_gate)
      {
         if (additionalGrants.IsEmpty && explicitDenies.IsEmpty)
         {
            if (_entries.Remove(key, out var removedEntry) && removedEntry.ExpiresAtUtc.HasValue)
            {
               _timedEntryCount--;
            }
         }
         else
         {
            var hadTimed = _entries.TryGetValue(key, out var existingEntry) && existingEntry.ExpiresAtUtc.HasValue;
            _entries[key] = new OverrideEntry(additionalGrants, explicitDenies, expiresAtUtc, reason);

            if (!hadTimed && expiresAtUtc.HasValue)
            {
               _timedEntryCount++;
            }
            else if (hadTimed && !expiresAtUtc.HasValue)
            {
               _timedEntryCount--;
            }

            if (_timedEntryCount >= _nextPruneThreshold)
            {
               PruneExpiredLocked(now);
            }
         }
      }

      Interlocked.Increment(ref _revision);
      return ValueTask.CompletedTask;
   }

   private ValueTask<bool> RemoveOverrideCore(
      PermissionPrincipalKind kind,
      string principalId,
      string? tenantId,
      PermissionScope scope,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(principalId))
      {
         return ValueTask.FromResult(false);
      }

      var tenantKey = NormalizeTenant(tenantId);
      bool removed;

      lock (_gate)
      {
         removed = _entries.Remove(new OverrideKey(tenantKey, kind, principalId, scope.Value), out var removedEntry);

         if (removed && removedEntry.ExpiresAtUtc.HasValue)
         {
            _timedEntryCount--;
         }
      }

      if (removed)
      {
         Interlocked.Increment(ref _revision);
      }

      return ValueTask.FromResult(removed);
   }

   private void PruneExpiredLocked(DateTimeOffset now)
   {
      List<OverrideKey>? expired = null;
      var activeTimed = 0;

      foreach (var pair in _entries)
      {
         if (!pair.Value.ExpiresAtUtc.HasValue)
         {
            continue;
         }

         if (pair.Value.ExpiresAtUtc.Value <= now)
         {
            expired ??= new List<OverrideKey>(8);
            expired.Add(pair.Key);
         }
         else
         {
            activeTimed++;
         }
      }

      if (expired is not null)
      {
         for (var i = 0; i < expired.Count; i++)
         {
            _entries.Remove(expired[i]);
         }
      }

      _timedEntryCount = activeTimed;
      _nextPruneThreshold = Math.Max(MinPruneThreshold, activeTimed * 2);
   }

   private static List<string> BuildEffectiveScopeList(ReadOnlySpan<PermissionScope> scopeHierarchy)
   {
      var list = new List<string>(scopeHierarchy.Length + 1)
      {
         PermissionScope.Global.Value
      };

      for (var i = 0; i < scopeHierarchy.Length; i++)
      {
         var scopeVal = scopeHierarchy[i].Value;

         if (!list.Contains(scopeVal))
         {
            list.Add(scopeVal);
         }
      }

      return list;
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

   private readonly record struct OverrideKey(
      string TenantKey,
      PermissionPrincipalKind Kind,
      string PrincipalId,
      string ScopeKey);

   private readonly record struct OverrideEntry(
      TMask AdditionalGrants,
      TMask ExplicitDenies,
      DateTimeOffset? ExpiresAtUtc,
      string? Reason);
}
