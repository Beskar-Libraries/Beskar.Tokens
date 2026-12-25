using System.Globalization;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore.Stores;

/// <summary>
/// Entity Framework Core backed <see cref="IRolePermissionStore{TMask}"/> combining durable database persistence
/// with a thread-safe O(1) in-memory read mirror for zero-latency runtime role resolution.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
/// <typeparam name="TDbContext">The EF Core <see cref="DbContext"/> hosting <see cref="PermissionRoleEntity"/>.</typeparam>
public sealed class EfCoreRolePermissionStore<TMask, TDbContext> : IRolePermissionStore<TMask>
   where TMask : struct, IPermissionMask<TMask>
   where TDbContext : DbContext
{
   private readonly IDbContextFactory<TDbContext> _contextFactory;
   private readonly IPermissionCatalog<TMask> _catalog;
   private readonly string _permissionSet;
   private readonly TimeProvider _timeProvider;
   private readonly Lock _syncGate = new();
   private volatile InMemoryRolePermissionStore<TMask> _mirror;
   private volatile bool _hydrated;

   /// <summary>Initializes a new <see cref="EfCoreRolePermissionStore{TMask, TDbContext}"/>.</summary>
   public EfCoreRolePermissionStore(
      IDbContextFactory<TDbContext> contextFactory,
      IPermissionCatalog<TMask> catalog,
      string? permissionSetName = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(contextFactory);
      ArgumentNullException.ThrowIfNull(catalog);

      _contextFactory = contextFactory;
      _catalog = catalog;
      _permissionSet = string.IsNullOrWhiteSpace(permissionSetName) ? typeof(TMask).Name : permissionSetName.Trim();
      _timeProvider = timeProvider ?? TimeProvider.System;
      _mirror = new InMemoryRolePermissionStore<TMask>(catalog);
   }

   /// <summary>Gets the logical permission set key stored in <see cref="PermissionRoleEntity.PermissionSet"/>.</summary>
   public string PermissionSetName => _permissionSet;

   /// <inheritdoc />
   public long Revision
   {
      get
      {
         EnsureHydrated();
         return _mirror.Revision;
      }
   }

   /// <inheritdoc />
   public bool TryGetRoleMask(ReadOnlySpan<char> roleName, out TMask mask, string? tenantId = null)
   {
      EnsureHydrated();
      return _mirror.TryGetRoleMask(roleName, out mask, tenantId);
   }

   /// <inheritdoc />
   public bool TryGetRoleDenyMask(ReadOnlySpan<char> roleName, out TMask denyMask, string? tenantId = null)
   {
      EnsureHydrated();
      return _mirror.TryGetRoleDenyMask(roleName, out denyMask, tenantId);
   }

   /// <inheritdoc />
   public TMask ResolveRoles(ReadOnlySpan<string> roleNames, string? tenantId = null)
   {
      EnsureHydrated();
      return _mirror.ResolveRoles(roleNames, tenantId);
   }

   /// <inheritdoc />
   public void ResolveRolesWithDenies(
      ReadOnlySpan<string> roleNames,
      out TMask grantedMask,
      out TMask explicitDenyMask,
      string? tenantId = null)
   {
      EnsureHydrated();
      _mirror.ResolveRolesWithDenies(roleNames, out grantedMask, out explicitDenyMask, tenantId);
   }

   /// <inheritdoc />
   public void SetRole(string roleName, TMask mask, string? tenantId = null, TMask explicitDenyMask = default)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);
      EnsureHydrated();

      var trimmedRole = roleName.Trim();
      var normalizedRole = trimmedRole.ToUpperInvariant();
      var tenantKey = string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;
      var allowCompact = mask.Except(explicitDenyMask).ToCompactString();
      var denyCompact = explicitDenyMask.ToCompactString();
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      using (var db = _contextFactory.CreateDbContext())
      {
         var set = db.Set<PermissionRoleEntity>();
         var existingRows = set
            .Where(e => e.PermissionSet == _permissionSet
               && e.TenantId == tenantKey
               && e.NormalizedRoleName == normalizedRole)
            .ToList();
         var existing = FindMatchingRole(existingRows, _permissionSet, tenantKey, normalizedRole);

         if (existing is null)
         {
            set.Add(new PermissionRoleEntity
            {
               PermissionSet = _permissionSet,
               TenantId = tenantKey,
               RoleName = trimmedRole,
               NormalizedRoleName = normalizedRole,
               AllowMaskCompact = allowCompact,
               DenyMaskCompact = denyCompact,
               UpdatedAtUtcTicks = nowTicks
            });
         }
         else
         {
            existing.RoleName = trimmedRole;
            existing.AllowMaskCompact = allowCompact;
            existing.DenyMaskCompact = denyCompact;
            existing.UpdatedAtUtcTicks = nowTicks;
         }

         db.SaveChanges();
      }

      _mirror.SetRole(trimmedRole, mask, tenantId, explicitDenyMask);
   }

   /// <summary>Asynchronously persists a dynamic or tenant-overridden role definition to EF Core and updates the read mirror.</summary>
   public async ValueTask SetRoleAsync(
      string roleName,
      TMask mask,
      string? tenantId = null,
      TMask explicitDenyMask = default,
      CancellationToken ct = default)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);
      await EnsureHydratedAsync(ct).ConfigureAwait(false);

      var trimmedRole = roleName.Trim();
      var normalizedRole = trimmedRole.ToUpperInvariant();
      var tenantKey = string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;
      var allowCompact = mask.Except(explicitDenyMask).ToCompactString();
      var denyCompact = explicitDenyMask.ToCompactString();
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<PermissionRoleEntity>();
      var existingRows = await set
         .Where(e => e.PermissionSet == _permissionSet
            && e.TenantId == tenantKey
            && e.NormalizedRoleName == normalizedRole)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingRole(existingRows, _permissionSet, tenantKey, normalizedRole);

      if (existing is null)
      {
         set.Add(new PermissionRoleEntity
         {
            PermissionSet = _permissionSet,
            TenantId = tenantKey,
            RoleName = trimmedRole,
            NormalizedRoleName = normalizedRole,
            AllowMaskCompact = allowCompact,
            DenyMaskCompact = denyCompact,
            UpdatedAtUtcTicks = nowTicks
         });
      }
      else
      {
         existing.RoleName = trimmedRole;
         existing.AllowMaskCompact = allowCompact;
         existing.DenyMaskCompact = denyCompact;
         existing.UpdatedAtUtcTicks = nowTicks;
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);
      _mirror.SetRole(trimmedRole, mask, tenantId, explicitDenyMask);
   }

   /// <inheritdoc />
   public bool RemoveRole(string roleName, string? tenantId = null)
   {
      if (string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      EnsureHydrated();

      var trimmedRole = roleName.Trim();
      var normalizedRole = trimmedRole.ToUpperInvariant();
      var tenantKey = string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;
      var removedFromDb = false;

      using (var db = _contextFactory.CreateDbContext())
      {
         var set = db.Set<PermissionRoleEntity>();
         var existingRows = set
            .Where(e => e.PermissionSet == _permissionSet
               && e.TenantId == tenantKey
               && e.NormalizedRoleName == normalizedRole)
            .ToList();
         var existing = FindMatchingRole(existingRows, _permissionSet, tenantKey, normalizedRole);

         if (existing is not null)
         {
            set.Remove(existing);
            db.SaveChanges();
            removedFromDb = true;
         }
      }

      var removedFromMirror = _mirror.RemoveRole(trimmedRole, tenantId);
      return removedFromDb || removedFromMirror;
   }

   /// <summary>Asynchronously removes a dynamic or tenant-overridden role from EF Core and updates the read mirror.</summary>
   public async ValueTask<bool> RemoveRoleAsync(string roleName, string? tenantId = null, CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      await EnsureHydratedAsync(ct).ConfigureAwait(false);

      var trimmedRole = roleName.Trim();
      var normalizedRole = trimmedRole.ToUpperInvariant();
      var tenantKey = string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;
      var removedFromDb = false;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<PermissionRoleEntity>();
      var existingRows = await set
         .Where(e => e.PermissionSet == _permissionSet
            && e.TenantId == tenantKey
            && e.NormalizedRoleName == normalizedRole)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingRole(existingRows, _permissionSet, tenantKey, normalizedRole);

      if (existing is not null)
      {
         set.Remove(existing);
         await db.SaveChangesAsync(ct).ConfigureAwait(false);
         removedFromDb = true;
      }

      var removedFromMirror = _mirror.RemoveRole(trimmedRole, tenantId);
      return removedFromDb || removedFromMirror;
   }

   /// <summary>Reloads all persisted role overrides for this permission set from EF Core into a fresh atomic mirror.</summary>
   public async ValueTask RefreshAsync(CancellationToken ct = default)
   {
      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var rows = await db.Set<PermissionRoleEntity>()
         .AsNoTracking()
         .Where(e => e.PermissionSet == _permissionSet)
         .ToListAsync(ct)
         .ConfigureAwait(false);

      var fresh = BuildMirrorFromRows(rows);

      lock (_syncGate)
      {
         _mirror = fresh;
         _hydrated = true;
      }
   }

   private void EnsureHydrated()
   {
      if (_hydrated)
      {
         return;
      }

      lock (_syncGate)
      {
         if (_hydrated)
         {
            return;
         }

         using var db = _contextFactory.CreateDbContext();
         var rows = db.Set<PermissionRoleEntity>()
            .AsNoTracking()
            .Where(e => e.PermissionSet == _permissionSet)
            .ToList();

         _mirror = BuildMirrorFromRows(rows);
         _hydrated = true;
      }
   }

   private async ValueTask EnsureHydratedAsync(CancellationToken ct)
   {
      if (_hydrated)
      {
         return;
      }

      await RefreshAsync(ct).ConfigureAwait(false);
   }

   private InMemoryRolePermissionStore<TMask> BuildMirrorFromRows(List<PermissionRoleEntity> rows)
   {
      var fresh = new InMemoryRolePermissionStore<TMask>(_catalog);

      for (var i = 0; i < rows.Count; i++)
      {
         var row = rows[i];

         if (!string.Equals(row.PermissionSet, _permissionSet, StringComparison.Ordinal))
         {
            continue;
         }

         if (!TryParseMaskStrict(row.AllowMaskCompact, out var allowMask)
            || !TryParseMaskStrict(row.DenyMaskCompact, out var denyMask))
         {
            throw new InvalidOperationException($"Corrupted persisted bitmask in PermissionRoles for set '{_permissionSet}', role '{row.RoleName}'.");
         }

         var tenant = string.IsNullOrEmpty(row.TenantId) ? null : row.TenantId;
         fresh.SetRole(row.RoleName, allowMask, tenant, denyMask);
      }

      return fresh;
   }

   private static PermissionRoleEntity? FindMatchingRole(
      List<PermissionRoleEntity> rows,
      string permissionSet,
      string tenantKey,
      string normalizedRole)
   {
      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].PermissionSet, permissionSet, StringComparison.Ordinal)
            && string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].NormalizedRoleName, normalizedRole, StringComparison.Ordinal))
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
}
