using System.Collections.Concurrent;
using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions;

/// <summary>
/// Thread-safe, tenant-aware role-to-bitmask store combining compile-time <see cref="IPermissionCatalog{TMask}"/> roles
/// with optional runtime global and per-tenant overrides using zero-allocation span lookups and case-sensitive tenant isolation.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public sealed class InMemoryRolePermissionStore<TMask> : IRolePermissionStore<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   private readonly IPermissionCatalog<TMask> _catalog;
   private readonly ConcurrentDictionary<string, RoleEntry> _globalRoles = new(StringComparer.OrdinalIgnoreCase);
   private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, RoleEntry>> _tenantRoles = new(StringComparer.Ordinal);
   private long _revision;

   /// <summary>Initializes a new <see cref="InMemoryRolePermissionStore{TMask}"/> backed by <paramref name="catalog"/>.</summary>
   public InMemoryRolePermissionStore(IPermissionCatalog<TMask> catalog)
   {
      ArgumentNullException.ThrowIfNull(catalog);
      _catalog = catalog;
   }

   /// <inheritdoc />
   public long Revision => Volatile.Read(ref _revision);

   /// <inheritdoc />
   public bool TryGetRoleMask(ReadOnlySpan<char> roleName, out TMask mask, string? tenantId = null)
   {
      if (TryGetRoleEntry(roleName, tenantId, out var entry))
      {
         mask = entry.AllowMask;
         return true;
      }

      mask = TMask.Empty;
      return false;
   }

   /// <inheritdoc />
   public bool TryGetRoleDenyMask(ReadOnlySpan<char> roleName, out TMask denyMask, string? tenantId = null)
   {
      if (TryGetRoleEntry(roleName, tenantId, out var entry))
      {
         denyMask = entry.DenyMask;
         return true;
      }

      denyMask = TMask.Empty;
      return false;
   }

   /// <inheritdoc />
   public TMask ResolveRoles(ReadOnlySpan<string> roleNames, string? tenantId = null)
   {
      ResolveRolesWithDenies(roleNames, out var granted, out _, tenantId);
      return granted;
   }

   /// <inheritdoc />
   public void ResolveRolesWithDenies(
      ReadOnlySpan<string> roleNames,
      out TMask grantedMask,
      out TMask explicitDenyMask,
      string? tenantId = null)
   {
      var combinedGrants = TMask.Empty;
      var combinedDenies = TMask.Empty;

      for (var i = 0; i < roleNames.Length; i++)
      {
         var roleName = roleNames[i];

         if (!string.IsNullOrEmpty(roleName) && TryGetRoleEntry(roleName.AsSpan(), tenantId, out var entry))
         {
            combinedGrants = combinedGrants.Union(entry.AllowMask);
            combinedDenies = combinedDenies.Union(entry.DenyMask);
         }
      }

      grantedMask = combinedGrants;
      explicitDenyMask = combinedDenies;
   }

   /// <inheritdoc />
   public void SetRole(string roleName, TMask mask, string? tenantId = null, TMask explicitDenyMask = default)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);
      var entry = new RoleEntry(mask.Except(explicitDenyMask), explicitDenyMask);

      if (string.IsNullOrEmpty(tenantId))
      {
         _globalRoles[roleName] = entry;
      }
      else
      {
         var tenantMap = _tenantRoles.GetOrAdd(
            tenantId,
            static _ => new ConcurrentDictionary<string, RoleEntry>(StringComparer.OrdinalIgnoreCase));
         tenantMap[roleName] = entry;
      }

      Interlocked.Increment(ref _revision);
   }

   /// <inheritdoc />
   public bool RemoveRole(string roleName, string? tenantId = null)
   {
      if (string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      bool removed;

      if (string.IsNullOrEmpty(tenantId))
      {
         removed = _globalRoles.TryRemove(roleName, out _);
      }
      else if (_tenantRoles.TryGetValue(tenantId, out var tenantMap))
      {
         removed = tenantMap.TryRemove(roleName, out _);
      }
      else
      {
         removed = false;
      }

      if (removed)
      {
         Interlocked.Increment(ref _revision);
      }

      return removed;
   }

   private bool TryGetRoleEntry(ReadOnlySpan<char> roleName, string? tenantId, out RoleEntry entry)
   {
      if (roleName.IsEmpty)
      {
         entry = default;
         return false;
      }

      if (!string.IsNullOrEmpty(tenantId)
         && !_tenantRoles.IsEmpty
         && _tenantRoles.TryGetValue(tenantId, out var tenantMap)
         && !tenantMap.IsEmpty)
      {
         var tenantLookup = tenantMap.GetAlternateLookup<ReadOnlySpan<char>>();

         if (tenantLookup.TryGetValue(roleName, out entry))
         {
            return true;
         }
      }

      if (!_globalRoles.IsEmpty)
      {
         var globalLookup = _globalRoles.GetAlternateLookup<ReadOnlySpan<char>>();

         if (globalLookup.TryGetValue(roleName, out entry))
         {
            return true;
         }
      }

      if (_catalog.TryGetRoleMask(roleName, out var allowMask))
      {
         _catalog.TryGetRoleDenyMask(roleName, out var denyMask);
         entry = new RoleEntry(allowMask, denyMask);
         return true;
      }

      entry = default;
      return false;
   }

   private readonly record struct RoleEntry(TMask AllowMask, TMask DenyMask);
}
