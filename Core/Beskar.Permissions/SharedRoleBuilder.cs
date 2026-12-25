using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions;

/// <summary>
/// Fluent builder used by <see cref="SharedRoleCatalog.ConfigureRole"/> to bind permissions for a single shared role name
/// across multiple modular <c>[PermissionSet]</c> stores.
/// </summary>
public sealed class SharedRoleBuilder
{
   private readonly string _roleName;
   private readonly string? _tenantId;

   internal SharedRoleBuilder(string roleName, string? tenantId)
   {
      _roleName = roleName;
      _tenantId = tenantId;
   }

   /// <summary>Gets the canonical role name being configured.</summary>
   public string RoleName => _roleName;

   /// <summary>Gets the optional tenant identifier for this role override (<see langword="null"/> for global).</summary>
   public string? TenantId => _tenantId;

   /// <summary>Binds <paramref name="allowMask"/> and optional <paramref name="explicitDenyMask"/> on <paramref name="store"/>.</summary>
   public SharedRoleBuilder On<TMask>(
      IRolePermissionStore<TMask> store,
      TMask allowMask,
      TMask explicitDenyMask = default)
      where TMask : struct, IPermissionMask<TMask>
   {
      ArgumentNullException.ThrowIfNull(store);
      store.SetRole(_roleName, allowMask, _tenantId, explicitDenyMask);
      return this;
   }

   /// <summary>Removes a dynamic override for this role on <paramref name="store"/>.</summary>
   public SharedRoleBuilder ResetOn<TMask>(IRolePermissionStore<TMask> store)
      where TMask : struct, IPermissionMask<TMask>
   {
      ArgumentNullException.ThrowIfNull(store);
      store.RemoveRole(_roleName, _tenantId);
      return this;
   }
}
