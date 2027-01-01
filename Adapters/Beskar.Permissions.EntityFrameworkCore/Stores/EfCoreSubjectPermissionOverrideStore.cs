using System.Globalization;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore.Stores;

/// <summary>
/// Entity Framework Core backed <see cref="ISubjectPermissionOverrideStore{TMask}"/> persisting per-user and per-group
/// runtime permission bitmask grants and explicit denies across hierarchical scopes with tick-exact expiration.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
/// <typeparam name="TDbContext">The EF Core <see cref="DbContext"/> hosting <see cref="PermissionOverrideEntity"/>.</typeparam>
public sealed class EfCoreSubjectPermissionOverrideStore<TMask, TDbContext> :
   ISubjectPermissionOverrideStore<TMask>,
   IPermissionGroupDeletionHandler,
   IEfCoreOverrideRevisionTarget
   where TMask : struct, IPermissionMask<TMask>
   where TDbContext : DbContext
{
   private const int MaxReasonLength = 512;
   private const int MaxUpsertConflictRetries = 3;
   private const int SqlInClauseBatchSize = 500;

   private readonly IDbContextFactory<TDbContext> _contextFactory;
   private readonly EfCorePermissionsFactoryCoordinator _coordinator;
   private readonly string _permissionSet;
   private readonly TimeProvider _timeProvider;
   private long _revision;

   /// <summary>Initializes a new <see cref="EfCoreSubjectPermissionOverrideStore{TMask, TDbContext}"/>.</summary>
   public EfCoreSubjectPermissionOverrideStore(
      IDbContextFactory<TDbContext> contextFactory,
      string? permissionSetName = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(contextFactory);

      string resolvedPermissionSet;

      if (permissionSetName is null)
      {
         resolvedPermissionSet = PermissionEntityKeyHash.ResolveDefaultPermissionSetName(typeof(TMask));
      }
      else
      {
         ArgumentException.ThrowIfNullOrWhiteSpace(permissionSetName);
         resolvedPermissionSet = permissionSetName.Trim();
      }

      ValidateIdentifier(resolvedPermissionSet, nameof(permissionSetName));

      _contextFactory = contextFactory;
      _coordinator = EfCorePermissionsFactoryCoordinator.ForFactory(contextFactory);
      _permissionSet = resolvedPermissionSet;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _coordinator.RegisterRevisionTarget(this);
   }

   /// <summary>Gets the logical permission set key stored in <see cref="PermissionOverrideEntity.PermissionSet"/>.</summary>
   public string PermissionSetName => _permissionSet;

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
      => SetOverrideCoreAsync(PermissionPrincipalKind.Subject, subjectId, additionalGrants, explicitDenies, tenantId, scope, expiresAtUtc, reason, ct);

   /// <inheritdoc />
   public ValueTask<bool> RemoveSubjectOverrideAsync(
      string subjectId,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RemoveOverrideCoreAsync(PermissionPrincipalKind.Subject, subjectId, tenantId, scope, ct);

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
      => SetOverrideCoreAsync(PermissionPrincipalKind.Group, groupId, additionalGrants, explicitDenies, tenantId, scope, expiresAtUtc, reason, ct);

   /// <inheritdoc />
   public ValueTask<bool> RemoveGroupOverrideAsync(
      string groupId,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RemoveOverrideCoreAsync(PermissionPrincipalKind.Group, groupId, tenantId, scope, ct);

   /// <inheritdoc />
   public async ValueTask<int> RemoveAllGroupOverridesAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(groupId) || PermissionEntityKeyHash.HasUnpairedSurrogates(groupId.AsSpan()))
      {
         return 0;
      }

      await _coordinator.EnterGroupOverrideGateAsync(ct).ConfigureAwait(false);

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionOverrideEntity>();
            var candidates = await set
               .Where(o => o.PermissionSet == _permissionSet
                  && o.TenantId == tenantKey
                  && o.PrincipalKind == (byte)PermissionPrincipalKind.Group
                  && o.PrincipalId == groupId)
               .ToListAsync(ct)
               .ConfigureAwait(false);

            var removedCount = 0;

            for (var i = 0; i < candidates.Count; i++)
            {
               var row = candidates[i];

               if (string.Equals(row.PermissionSet, _permissionSet, StringComparison.Ordinal)
                  && string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal)
                  && string.Equals(row.PrincipalId, groupId, StringComparison.Ordinal))
               {
                  set.Remove(row);
                  removedCount++;
               }
            }

            if (removedCount == 0)
            {
               return 0;
            }

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               Interlocked.Increment(ref _revision);
               return removedCount;
            }
            catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
            catch (DbUpdateConcurrencyException)
            {
               return 0;
            }
         }

         return 0;
      }
      finally
      {
         _coordinator.ExitGroupOverrideGate();
      }
   }

   /// <inheritdoc />
   ValueTask<int> IPermissionGroupDeletionHandler.OnGroupDeletedAsync(string groupId, string? tenantId, CancellationToken ct)
      => RemoveAllGroupOverridesAsync(groupId, tenantId, ct);

   /// <inheritdoc />
   void IEfCoreOverrideRevisionTarget.NotifyExternalMutation()
      => Interlocked.Increment(ref _revision);

   /// <inheritdoc />
   public async ValueTask<PermissionOverrideResolution<TMask>> ResolveOverridesAsync(
      string subjectId,
      ReadOnlyMemory<string> groupIds,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(subjectId) && groupIds.IsEmpty)
      {
         return PermissionOverrideResolution<TMask>.Empty;
      }

      var scopeSet = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var scopeArray = scopeSet.ToArray();
      var groupSet = new HashSet<string>(StringComparer.Ordinal);
      var groupSpan = groupIds.Span;

      for (var i = 0; i < groupSpan.Length; i++)
      {
         if (!string.IsNullOrWhiteSpace(groupSpan[i]))
         {
            groupSet.Add(groupSpan[i]);
         }
      }

      var groupArray = groupSet.ToArray();
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var hasSubject = !string.IsNullOrWhiteSpace(subjectId);

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var overrideSet = db.Set<PermissionOverrideEntity>();
      var rows = new List<PermissionOverrideEntity>();

      for (var scopeOffset = 0; scopeOffset < scopeArray.Length; scopeOffset += SqlInClauseBatchSize)
      {
         var scopeLen = Math.Min(SqlInClauseBatchSize, scopeArray.Length - scopeOffset);
         var scopeChunk = scopeOffset == 0 && scopeLen == scopeArray.Length
            ? scopeArray
            : scopeArray[scopeOffset..(scopeOffset + scopeLen)];

         if (hasSubject)
         {
            var subjectRows = await overrideSet
               .AsNoTracking()
               .Where(o => o.PermissionSet == _permissionSet
                  && o.TenantId == tenantKey
                  && scopeChunk.Contains(o.ScopeKey)
                  && (o.ExpiresAtUtcTicks == null || o.ExpiresAtUtcTicks > nowTicks)
                  && o.PrincipalKind == (byte)PermissionPrincipalKind.Subject
                  && o.PrincipalId == subjectId)
               .ToListAsync(ct)
               .ConfigureAwait(false);

            rows.AddRange(subjectRows);
         }

         for (var groupOffset = 0; groupOffset < groupArray.Length; groupOffset += SqlInClauseBatchSize)
         {
            var groupLen = Math.Min(SqlInClauseBatchSize, groupArray.Length - groupOffset);
            var groupChunk = groupOffset == 0 && groupLen == groupArray.Length
               ? groupArray
               : groupArray[groupOffset..(groupOffset + groupLen)];

            var groupRows = await overrideSet
               .AsNoTracking()
               .Where(o => o.PermissionSet == _permissionSet
                  && o.TenantId == tenantKey
                  && scopeChunk.Contains(o.ScopeKey)
                  && (o.ExpiresAtUtcTicks == null || o.ExpiresAtUtcTicks > nowTicks)
                  && o.PrincipalKind == (byte)PermissionPrincipalKind.Group
                  && groupChunk.Contains(o.PrincipalId))
               .ToListAsync(ct)
               .ConfigureAwait(false);

            rows.AddRange(groupRows);
         }
      }

      var grants = TMask.Empty;
      var denies = TMask.Empty;

      for (var i = 0; i < rows.Count; i++)
      {
         var row = rows[i];

         if (!string.Equals(row.PermissionSet, _permissionSet, StringComparison.Ordinal)
            || !string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal)
            || !scopeSet.Contains(row.ScopeKey))
         {
            continue;
         }

         var matches = row.PrincipalKind == (byte)PermissionPrincipalKind.Subject
            ? hasSubject && string.Equals(row.PrincipalId, subjectId, StringComparison.Ordinal)
            : groupSet.Contains(row.PrincipalId);

         if (!matches)
         {
            continue;
         }

         if (!TryParseMaskStrict(row.AllowMaskCompact, out var allowMask)
            || !TryParseMaskStrict(row.DenyMaskCompact, out var denyMask))
         {
            throw new InvalidOperationException($"Corrupted persisted bitmask in PermissionOverrides for set '{_permissionSet}', principal '{row.PrincipalId}'.");
         }

         grants = grants.Union(allowMask);
         denies = denies.Union(denyMask);
      }

      return new PermissionOverrideResolution<TMask>(grants, denies);
   }

   private async ValueTask SetOverrideCoreAsync(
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
      ValidateIdentifier(principalId, nameof(principalId));
      var tenantKey = NormalizeTenant(tenantId);
      ValidateReason(reason);

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Permission override expiry must be in the future.");
      }

      var scopeKey = scope.Value;
      var kindByte = (byte)kind;
      var isClearing = additionalGrants.IsEmpty && explicitDenies.IsEmpty;
      var allowCompact = isClearing ? string.Empty : ValidatePersistedMask(additionalGrants, nameof(additionalGrants));
      var denyCompact = isClearing ? string.Empty : ValidatePersistedMask(explicitDenies, nameof(explicitDenies));
      long? expTicks = expiresAtUtc?.UtcTicks;
      var keyHash = PermissionEntityKeyHash.ForOverride(_permissionSet, tenantKey, kindByte, principalId, scopeKey);
      var lockGroupGate = kind == PermissionPrincipalKind.Group;

      if (lockGroupGate)
      {
         await _coordinator.EnterGroupOverrideGateAsync(ct).ConfigureAwait(false);
      }

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionOverrideEntity>();
            var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (isClearing)
            {
               if (existing is not null)
               {
                  EnsureOverrideEntityMatches(existing, _permissionSet, tenantKey, kindByte, principalId, scopeKey);
                  set.Remove(existing);

                  try
                  {
                     await db.SaveChangesAsync(ct).ConfigureAwait(false);
                  }
                  catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
                  {
                     continue;
                  }
                  catch (DbUpdateConcurrencyException)
                  {
                     // ignored
                  }
               }

               Interlocked.Increment(ref _revision);
               return;
            }

            if (existing is null)
            {
               set.Add(new PermissionOverrideEntity
               {
                  KeyHash = keyHash,
                  PermissionSet = _permissionSet,
                  TenantId = tenantKey,
                  PrincipalKind = kindByte,
                  PrincipalId = principalId,
                  ScopeKey = scopeKey,
                  AllowMaskCompact = allowCompact,
                  DenyMaskCompact = denyCompact,
                  Reason = reason,
                  UpdatedAtUtcTicks = now.UtcTicks,
                  ExpiresAtUtcTicks = expTicks
               });
            }
            else
            {
               EnsureOverrideEntityMatches(existing, _permissionSet, tenantKey, kindByte, principalId, scopeKey);
               existing.AllowMaskCompact = allowCompact;
               existing.DenyMaskCompact = denyCompact;
               existing.Reason = reason;
               existing.UpdatedAtUtcTicks = now.UtcTicks;
               existing.ExpiresAtUtcTicks = expTicks;
            }

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               Interlocked.Increment(ref _revision);
               return;
            }
            catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
         }
      }
      finally
      {
         if (lockGroupGate)
         {
            _coordinator.ExitGroupOverrideGate();
         }
      }
   }

   private async ValueTask<bool> RemoveOverrideCoreAsync(
      PermissionPrincipalKind kind,
      string principalId,
      string? tenantId,
      PermissionScope scope,
      CancellationToken ct)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(principalId) || PermissionEntityKeyHash.HasUnpairedSurrogates(principalId.AsSpan()))
      {
         return false;
      }

      var scopeKey = scope.Value;
      var kindByte = (byte)kind;
      var keyHash = PermissionEntityKeyHash.ForOverride(_permissionSet, tenantKey, kindByte, principalId, scopeKey);
      var lockGroupGate = kind == PermissionPrincipalKind.Group;

      if (lockGroupGate)
      {
         await _coordinator.EnterGroupOverrideGateAsync(ct).ConfigureAwait(false);
      }

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionOverrideEntity>();
            var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (existing is null)
            {
               return false;
            }

            EnsureOverrideEntityMatches(existing, _permissionSet, tenantKey, kindByte, principalId, scopeKey);
            set.Remove(existing);

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               Interlocked.Increment(ref _revision);
               return true;
            }
            catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
            catch (DbUpdateConcurrencyException)
            {
               return false;
            }
         }

         return false;
      }
      finally
      {
         if (lockGroupGate)
         {
            _coordinator.ExitGroupOverrideGate();
         }
      }
   }

   private static string ValidatePersistedMask(TMask mask, string paramName)
   {
      var compact = mask.ToCompactString();

      if (compact.Length > 160
         || !TryParseMaskStrict(compact, out var parsed)
         || !parsed.Equals(mask))
      {
         throw new ArgumentException("Permission mask cannot be serialized as a valid canonical bitmask for this permission set.", paramName);
      }

      return compact;
   }

   private static bool TryParseMaskStrict(string raw, out TMask mask)
   {
      if (string.IsNullOrEmpty(raw))
      {
         mask = TMask.Empty;
         return true;
      }

      return TMask.TryParse(raw.AsSpan(), CultureInfo.InvariantCulture, out mask);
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
   {
      if (string.IsNullOrEmpty(tenantId))
      {
         return string.Empty;
      }

      ValidateIdentifier(tenantId, nameof(tenantId));
      return tenantId;
   }

   private static void ValidateReason(string? reason)
   {
      if (reason is null)
      {
         return;
      }

      if (reason.Length > MaxReasonLength)
      {
         throw new ArgumentException($"Override reason exceeds {MaxReasonLength} characters.", nameof(reason));
      }

      for (var i = 0; i < reason.Length; i++)
      {
         if (char.IsControl(reason[i]))
         {
            throw new ArgumentException("Override reason cannot contain control characters.", nameof(reason));
         }
      }

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(reason.AsSpan()))
      {
         throw new ArgumentException("Override reason cannot contain unpaired UTF-16 surrogates.", nameof(reason));
      }
   }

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

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(value.AsSpan()))
      {
         throw new ArgumentException("Identifier cannot contain unpaired UTF-16 surrogates.", paramName);
      }
   }

   private static void EnsureOverrideEntityMatches(
      PermissionOverrideEntity entity,
      string permissionSet,
      string tenantKey,
      byte principalKind,
      string principalId,
      string scopeKey)
   {
      if (!string.Equals(entity.PermissionSet, permissionSet, StringComparison.Ordinal)
         || !string.Equals(entity.TenantId, tenantKey, StringComparison.Ordinal)
         || entity.PrincipalKind != principalKind
         || !string.Equals(entity.PrincipalId, principalId, StringComparison.Ordinal)
         || !string.Equals(entity.ScopeKey, scopeKey, StringComparison.Ordinal))
      {
         throw new InvalidOperationException("Persisted permission override entity key mismatch detected.");
      }
   }
}
