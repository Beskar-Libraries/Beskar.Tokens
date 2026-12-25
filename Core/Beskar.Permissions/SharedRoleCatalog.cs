using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions;

/// <summary>
/// Coordinates a unified set of shared role names (such as <c>"Owner"</c>, <c>"Maintainer"</c>, <c>"Contributor"</c>, or <c>"Contractor"</c>)
/// across multiple modular <c>[PermissionSet]</c> domain role stores so every bounded context shares one consistent role catalog.
/// </summary>
public sealed class SharedRoleCatalog
{
   private readonly Lock _gate = new();
   private readonly HashSet<string> _roleNames = new(StringComparer.OrdinalIgnoreCase);

   /// <summary>Gets all role names registered in this shared catalog.</summary>
   public IReadOnlyCollection<string> RoleNames
   {
      get
      {
         lock (_gate)
         {
            return [.. _roleNames];
         }
      }
   }

   /// <summary>Returns <see langword="true"/> when <paramref name="roleName"/> has been registered in this catalog.</summary>
   public bool ContainsRole(string roleName)
   {
      if (string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      lock (_gate)
      {
         return _roleNames.Contains(roleName);
      }
   }

   /// <summary>
   /// Defines or updates <paramref name="roleName"/> consistently across one or more modular domain role stores
   /// (globally or scoped to <paramref name="tenantId"/>).
   /// </summary>
   public SharedRoleCatalog ConfigureRole(
      string roleName,
      Action<SharedRoleBuilder> configure,
      string? tenantId = null)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);
      ArgumentNullException.ThrowIfNull(configure);

      var trimmedRole = roleName.Trim();
      var builder = new SharedRoleBuilder(trimmedRole, tenantId);
      configure(builder);

      lock (_gate)
      {
         _roleNames.Add(trimmedRole);
      }

      return this;
   }

   /// <summary>
   /// Registers a single domain role binding for <paramref name="roleName"/> on <paramref name="store"/>.
   /// </summary>
   public SharedRoleCatalog Bind<TMask>(
      IRolePermissionStore<TMask> store,
      string roleName,
      TMask allowMask,
      string? tenantId = null,
      TMask explicitDenyMask = default)
      where TMask : struct, IPermissionMask<TMask>
   {
      ArgumentNullException.ThrowIfNull(store);
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);

      var trimmedRole = roleName.Trim();
      store.SetRole(trimmedRole, allowMask, tenantId, explicitDenyMask);

      lock (_gate)
      {
         _roleNames.Add(trimmedRole);
      }

      return this;
   }
}
