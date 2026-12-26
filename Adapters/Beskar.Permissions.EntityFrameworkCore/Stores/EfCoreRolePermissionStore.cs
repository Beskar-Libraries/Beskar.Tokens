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
public sealed class EfCoreRolePermissionStore<TMask, TDbContext> : IRolePermissionStore<TMask>, IDisposable
   where TMask : struct, IPermissionMask<TMask>
   where TDbContext : DbContext
{
   private const int MaxUpsertConflictRetries = 3;

   private readonly IDbContextFactory<TDbContext> _contextFactory;
   private readonly IPermissionCatalog<TMask> _catalog;
   private readonly string _permissionSet;
   private readonly TimeProvider _timeProvider;
   private readonly DisposableAsyncGate _writeRefreshGate = new();
   private volatile InMemoryRolePermissionStore<TMask> _mirror;
   private volatile bool _hydrated;
   private long _revision;

   /// <summary>Initializes a new <see cref="EfCoreRolePermissionStore{TMask, TDbContext}"/>.</summary>
   public EfCoreRolePermissionStore(
      IDbContextFactory<TDbContext> contextFactory,
      IPermissionCatalog<TMask> catalog,
      string? permissionSetName = null,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(contextFactory);
      ArgumentNullException.ThrowIfNull(catalog);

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
      _catalog = catalog;
      _permissionSet = resolvedPermissionSet;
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
         return Volatile.Read(ref _revision);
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
      var (trimmedRole, normalizedRole) = ValidateRoleName(roleName);
      var tenantKey = NormalizeTenant(tenantId);
      var normalizedTenant = string.IsNullOrEmpty(tenantKey) ? null : tenantKey;
      var effectiveAllow = mask.Except(explicitDenyMask);
      var allowCompact = ValidatePersistedMask(effectiveAllow, nameof(mask));
      var denyCompact = ValidatePersistedMask(explicitDenyMask, nameof(explicitDenyMask));
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var keyHash = PermissionEntityKeyHash.ForRole(_permissionSet, tenantKey, normalizedRole);

      _writeRefreshGate.Enter(this);

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            using var db = _contextFactory.CreateDbContext();
            var set = db.Set<PermissionRoleEntity>();
            var existing = set.Find(keyHash);

            if (existing is null)
            {
               set.Add(new PermissionRoleEntity
               {
                  KeyHash = keyHash,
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
               EnsureRoleEntityMatches(existing, _permissionSet, tenantKey, normalizedRole);
               existing.RoleName = trimmedRole;
               existing.AllowMaskCompact = allowCompact;
               existing.DenyMaskCompact = denyCompact;
               existing.UpdatedAtUtcTicks = nowTicks;
            }

            try
            {
               db.SaveChanges();
               break;
            }
            catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
         }

         if (_hydrated)
         {
            _mirror.SetRole(trimmedRole, mask, normalizedTenant, explicitDenyMask);
         }

         Interlocked.Increment(ref _revision);
      }
      finally
      {
         _writeRefreshGate.Exit();
      }
   }

   /// <summary>Asynchronously persists a dynamic or tenant-overridden role definition to EF Core and updates the read mirror.</summary>
   public async ValueTask SetRoleAsync(
      string roleName,
      TMask mask,
      string? tenantId = null,
      TMask explicitDenyMask = default,
      CancellationToken ct = default)
   {
      var (trimmedRole, normalizedRole) = ValidateRoleName(roleName);
      var tenantKey = NormalizeTenant(tenantId);
      var normalizedTenant = string.IsNullOrEmpty(tenantKey) ? null : tenantKey;
      var effectiveAllow = mask.Except(explicitDenyMask);
      var allowCompact = ValidatePersistedMask(effectiveAllow, nameof(mask));
      var denyCompact = ValidatePersistedMask(explicitDenyMask, nameof(explicitDenyMask));
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var keyHash = PermissionEntityKeyHash.ForRole(_permissionSet, tenantKey, normalizedRole);

      await _writeRefreshGate.EnterAsync(this, ct).ConfigureAwait(false);

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionRoleEntity>();
            var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (existing is null)
            {
               set.Add(new PermissionRoleEntity
               {
                  KeyHash = keyHash,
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
               EnsureRoleEntityMatches(existing, _permissionSet, tenantKey, normalizedRole);
               existing.RoleName = trimmedRole;
               existing.AllowMaskCompact = allowCompact;
               existing.DenyMaskCompact = denyCompact;
               existing.UpdatedAtUtcTicks = nowTicks;
            }

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               break;
            }
            catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
         }

         if (_hydrated)
         {
            _mirror.SetRole(trimmedRole, mask, normalizedTenant, explicitDenyMask);
         }

         Interlocked.Increment(ref _revision);
      }
      finally
      {
         _writeRefreshGate.Exit();
      }
   }

   /// <inheritdoc />
   public bool RemoveRole(string roleName, string? tenantId = null)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      var trimmedRole = roleName.Trim();

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(trimmedRole.AsSpan()))
      {
         return false;
      }
      var normalizedRole = PermissionEntityKeyHash.NormalizeRoleNameOrdinalIgnoreCase(trimmedRole);
      var normalizedTenant = string.IsNullOrEmpty(tenantKey) ? null : tenantKey;
      var keyHash = PermissionEntityKeyHash.ForRole(_permissionSet, tenantKey, normalizedRole);

      _writeRefreshGate.Enter(this);

      try
      {
         var removedFromDb = false;

         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            using var db = _contextFactory.CreateDbContext();
            var set = db.Set<PermissionRoleEntity>();
            var existing = set.Find(keyHash);

            if (existing is null)
            {
               break;
            }

            EnsureRoleEntityMatches(existing, _permissionSet, tenantKey, normalizedRole);
            set.Remove(existing);

            try
            {
               db.SaveChanges();
               removedFromDb = true;
               break;
            }
            catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
            catch (DbUpdateConcurrencyException)
            {
               break;
            }
         }

         var removedFromMirror = _hydrated && _mirror.RemoveRole(trimmedRole, normalizedTenant);

         if (removedFromDb || removedFromMirror)
         {
            Interlocked.Increment(ref _revision);
         }

         return removedFromDb || removedFromMirror;
      }
      finally
      {
         _writeRefreshGate.Exit();
      }
   }

   /// <summary>Asynchronously removes a dynamic or tenant-overridden role from EF Core and updates the read mirror.</summary>
   public async ValueTask<bool> RemoveRoleAsync(string roleName, string? tenantId = null, CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      var trimmedRole = roleName.Trim();

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(trimmedRole.AsSpan()))
      {
         return false;
      }
      var normalizedRole = PermissionEntityKeyHash.NormalizeRoleNameOrdinalIgnoreCase(trimmedRole);
      var normalizedTenant = string.IsNullOrEmpty(tenantKey) ? null : tenantKey;
      var keyHash = PermissionEntityKeyHash.ForRole(_permissionSet, tenantKey, normalizedRole);

      await _writeRefreshGate.EnterAsync(this, ct).ConfigureAwait(false);

      try
      {
         var removedFromDb = false;

         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionRoleEntity>();
            var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (existing is null)
            {
               break;
            }

            EnsureRoleEntityMatches(existing, _permissionSet, tenantKey, normalizedRole);
            set.Remove(existing);

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               removedFromDb = true;
               break;
            }
            catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
            catch (DbUpdateConcurrencyException)
            {
               break;
            }
         }

         var removedFromMirror = _hydrated && _mirror.RemoveRole(trimmedRole, normalizedTenant);

         if (removedFromDb || removedFromMirror)
         {
            Interlocked.Increment(ref _revision);
         }

         return removedFromDb || removedFromMirror;
      }
      finally
      {
         _writeRefreshGate.Exit();
      }
   }

   /// <summary>Reloads all persisted role overrides for this permission set from EF Core into a fresh atomic mirror.</summary>
   public async ValueTask RefreshAsync(CancellationToken ct = default)
   {
      await _writeRefreshGate.EnterAsync(this, ct).ConfigureAwait(false);

      try
      {
         await RefreshUnderGateAsync(ct).ConfigureAwait(false);
      }
      finally
      {
         _writeRefreshGate.Exit();
      }
   }

   private void EnsureHydrated()
   {
      if (_hydrated)
      {
         return;
      }

      _writeRefreshGate.Enter(this);

      try
      {
         EnsureHydratedUnderGate();
      }
      finally
      {
         _writeRefreshGate.Exit();
      }
   }

   private void EnsureHydratedUnderGate()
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
      Interlocked.Increment(ref _revision);
      _hydrated = true;
   }

   private async ValueTask EnsureHydratedUnderGateAsync(CancellationToken ct)
   {
      if (_hydrated)
      {
         return;
      }

      await RefreshUnderGateAsync(ct).ConfigureAwait(false);
   }

   private async ValueTask RefreshUnderGateAsync(CancellationToken ct)
   {
      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var rows = await db.Set<PermissionRoleEntity>()
         .AsNoTracking()
         .Where(e => e.PermissionSet == _permissionSet)
         .ToListAsync(ct)
         .ConfigureAwait(false);

      var fresh = BuildMirrorFromRows(rows);
      _mirror = fresh;
      Interlocked.Increment(ref _revision);
      _hydrated = true;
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

   /// <summary>Disposes internal synchronization resources held by this store.</summary>
   public void Dispose()
      => _writeRefreshGate.Dispose();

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

   private static string NormalizeTenant(string? tenantId)
   {
      if (string.IsNullOrEmpty(tenantId))
      {
         return string.Empty;
      }

      ValidateIdentifier(tenantId, nameof(tenantId));
      return tenantId;
   }

   private static (string TrimmedRole, string NormalizedRole) ValidateRoleName(string roleName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);
      var trimmed = roleName.Trim();
      ValidateIdentifier(trimmed, nameof(roleName));
      var normalized = PermissionEntityKeyHash.NormalizeRoleNameOrdinalIgnoreCase(trimmed);

      if (normalized.Length > 128)
      {
         throw new ArgumentException("Normalized role name exceeds 128 characters.", nameof(roleName));
      }

      return (trimmed, normalized);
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

   private static void EnsureRoleEntityMatches(
      PermissionRoleEntity entity,
      string permissionSet,
      string tenantKey,
      string normalizedRole)
   {
      if (!string.Equals(entity.PermissionSet, permissionSet, StringComparison.Ordinal)
         || !string.Equals(entity.TenantId, tenantKey, StringComparison.Ordinal)
         || !string.Equals(entity.NormalizedRoleName, normalizedRole, StringComparison.Ordinal))
      {
         throw new InvalidOperationException("Persisted role entity key mismatch detected.");
      }
   }
}
