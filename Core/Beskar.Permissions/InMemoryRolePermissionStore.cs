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
   private readonly Lock _tenantBucketGate = new();
   private readonly ConcurrentDictionary<string, RoleEntry> _globalRoles = new(StringComparer.OrdinalIgnoreCase);
   private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, RoleEntry>> _tenantRoles = new(StringComparer.Ordinal);
   private int _hasGlobalRoles;
   private int _hasTenantRoles;
   private long _revision;

   /// <summary>Initializes a new <see cref="InMemoryRolePermissionStore{TMask}"/> backed by <paramref name="catalog"/>.</summary>
   public InMemoryRolePermissionStore(IPermissionCatalog<TMask> catalog)
   {
      ArgumentNullException.ThrowIfNull(catalog);
      _catalog = catalog;
   }

   internal int TenantBucketCount => _tenantRoles.Count;

   /// <inheritdoc />
   public long Revision => Volatile.Read(ref _revision);

   /// <inheritdoc />
   public bool TryGetRoleMask(ReadOnlySpan<char> roleName, out TMask mask, string? tenantId = null)
   {
      if (TryGetRoleEntry(roleName, tenantId, useDirectCatalogMask: false, out var entry))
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
      if (TryGetRoleEntry(roleName, tenantId, useDirectCatalogMask: false, out var entry))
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
      ResolveRolesWithDenies(roleNames, out var granted, out var explicitDenyMask, tenantId);
      var unDeniedDirect = granted.Except(explicitDenyMask);
      return _catalog.ExpandImplications(unDeniedDirect).Except(explicitDenyMask);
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

         if (!string.IsNullOrEmpty(roleName) && TryGetRoleEntry(roleName.AsSpan(), tenantId, useDirectCatalogMask: true, out var entry))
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

      var trimmedRole = roleName.Trim();
      ValidateIdentifier(trimmedRole, nameof(roleName));

      if (!string.IsNullOrEmpty(tenantId))
      {
         ValidateIdentifier(tenantId, nameof(tenantId));
      }

      var entry = new RoleEntry(mask.Except(explicitDenyMask), explicitDenyMask);

      if (string.IsNullOrEmpty(tenantId))
      {
         _globalRoles[trimmedRole] = entry;
         Volatile.Write(ref _hasGlobalRoles, 1);
      }
      else
      {
         lock (_tenantBucketGate)
         {
            var tenantMap = _tenantRoles.GetOrAdd(
               tenantId,
               static _ => new ConcurrentDictionary<string, RoleEntry>(StringComparer.OrdinalIgnoreCase));
            tenantMap[trimmedRole] = entry;
            Volatile.Write(ref _hasTenantRoles, 1);
         }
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

      var trimmedRole = roleName.Trim();
      bool removed;

      if (string.IsNullOrEmpty(tenantId))
      {
         removed = Volatile.Read(ref _hasGlobalRoles) != 0 && _globalRoles.TryRemove(trimmedRole, out _);
      }
      else if (Volatile.Read(ref _hasTenantRoles) != 0)
      {
         lock (_tenantBucketGate)
         {
            if (_tenantRoles.TryGetValue(tenantId, out var tenantMap))
            {
               removed = tenantMap.TryRemove(trimmedRole, out _);

               if (removed && tenantMap.IsEmpty)
               {
                  _tenantRoles.TryRemove(tenantId, out _);
               }
            }
            else
            {
               removed = false;
            }
         }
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

   private bool TryGetRoleEntry(ReadOnlySpan<char> roleName, string? tenantId, bool useDirectCatalogMask, out RoleEntry entry)
   {
      var trimmedRole = roleName.Trim();

      if (trimmedRole.IsEmpty)
      {
         entry = default;
         return false;
      }

      if (!string.IsNullOrEmpty(tenantId)
         && Volatile.Read(ref _hasTenantRoles) != 0
         && _tenantRoles.TryGetValue(tenantId, out var tenantMap))
      {
         var tenantLookup = tenantMap.GetAlternateLookup<ReadOnlySpan<char>>();

         if (tenantLookup.TryGetValue(trimmedRole, out entry))
         {
            return true;
         }
      }

      if (Volatile.Read(ref _hasGlobalRoles) != 0)
      {
         var globalLookup = _globalRoles.GetAlternateLookup<ReadOnlySpan<char>>();

         if (globalLookup.TryGetValue(trimmedRole, out entry))
         {
            return true;
         }
      }

      var foundCatalogRole = useDirectCatalogMask
         ? _catalog.TryGetRoleDirectMask(trimmedRole, out var allowMask)
         : _catalog.TryGetRoleMask(trimmedRole, out allowMask);

      if (foundCatalogRole)
      {
         _catalog.TryGetRoleDenyMask(trimmedRole, out var denyMask);
         entry = new RoleEntry(allowMask, denyMask);
         return true;
      }

      entry = default;
      return false;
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

   private readonly record struct RoleEntry(TMask AllowMask, TMask DenyMask);
}
