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
public sealed class EfCoreSubjectPermissionOverrideStore<TMask, TDbContext> : ISubjectPermissionOverrideStore<TMask>
   where TMask : struct, IPermissionMask<TMask>
   where TDbContext : DbContext
{
   private const int MaxReasonLength = 512;
   private const int MaxUpsertConflictRetries = 3;

   private readonly IDbContextFactory<TDbContext> _contextFactory;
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

      var resolvedPermissionSet = string.IsNullOrWhiteSpace(permissionSetName)
         ? typeof(TMask).FullName ?? typeof(TMask).Name
         : permissionSetName.Trim();
      ValidateIdentifier(resolvedPermissionSet, nameof(permissionSetName));

      _contextFactory = contextFactory;
      _permissionSet = resolvedPermissionSet;
      _timeProvider = timeProvider ?? TimeProvider.System;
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
      var rows = await db.Set<PermissionOverrideEntity>()
         .AsNoTracking()
         .Where(o => o.PermissionSet == _permissionSet
            && o.TenantId == tenantKey
            && scopeArray.Contains(o.ScopeKey)
            && (o.ExpiresAtUtcTicks == null || o.ExpiresAtUtcTicks > nowTicks)
            && ((hasSubject && o.PrincipalKind == (byte)PermissionPrincipalKind.Subject && o.PrincipalId == subjectId)
               || (groupArray.Length > 0 && o.PrincipalKind == (byte)PermissionPrincipalKind.Group && groupArray.Contains(o.PrincipalId))))
         .ToListAsync(ct)
         .ConfigureAwait(false);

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
      var allowCompact = isClearing ? string.Empty : additionalGrants.ToCompactString();
      var denyCompact = isClearing ? string.Empty : explicitDenies.ToCompactString();
      long? expTicks = expiresAtUtc?.UtcTicks;

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<PermissionOverrideEntity>();
         var existingRows = await set
            .Where(o => o.PermissionSet == _permissionSet
               && o.TenantId == tenantKey
               && o.PrincipalKind == kindByte
               && o.PrincipalId == principalId
               && o.ScopeKey == scopeKey)
            .ToListAsync(ct)
            .ConfigureAwait(false);
         var existing = FindMatchingOverride(existingRows, _permissionSet, tenantKey, principalId, scopeKey);

         if (isClearing)
         {
            if (existing is not null)
            {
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

   private async ValueTask<bool> RemoveOverrideCoreAsync(
      PermissionPrincipalKind kind,
      string principalId,
      string? tenantId,
      PermissionScope scope,
      CancellationToken ct)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(principalId))
      {
         return false;
      }

      var scopeKey = scope.Value;
      var kindByte = (byte)kind;

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<PermissionOverrideEntity>();
         var existingRows = await set
            .Where(o => o.PermissionSet == _permissionSet
               && o.TenantId == tenantKey
               && o.PrincipalKind == kindByte
               && o.PrincipalId == principalId
               && o.ScopeKey == scopeKey)
            .ToListAsync(ct)
            .ConfigureAwait(false);
         var existing = FindMatchingOverride(existingRows, _permissionSet, tenantKey, principalId, scopeKey);

         if (existing is null)
         {
            return false;
         }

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

   private static PermissionOverrideEntity? FindMatchingOverride(
      List<PermissionOverrideEntity> rows,
      string permissionSet,
      string tenantKey,
      string principalId,
      string scopeKey)
   {
      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].PermissionSet, permissionSet, StringComparison.Ordinal)
            && string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].PrincipalId, principalId, StringComparison.Ordinal)
            && string.Equals(rows[i].ScopeKey, scopeKey, StringComparison.Ordinal))
         {
            return rows[i];
         }
      }

      return null;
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
   }
}
