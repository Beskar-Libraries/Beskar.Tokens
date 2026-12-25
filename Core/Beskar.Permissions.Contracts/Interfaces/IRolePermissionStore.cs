namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Thread-safe, tenant-aware store resolving named roles to compiled bitmasks with optional dynamic overrides.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public interface IRolePermissionStore<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets a monotonically increasing revision counter incremented whenever role definitions change.</summary>
   public long Revision { get; }

   /// <summary>Resolves <paramref name="roleName"/> within <paramref name="tenantId"/> (falling back to global or compile-time roles).</summary>
   public bool TryGetRoleMask(ReadOnlySpan<char> roleName, out TMask mask, string? tenantId = null);

   /// <summary>Resolves explicit denies associated with <paramref name="roleName"/> within <paramref name="tenantId"/>.</summary>
   public bool TryGetRoleDenyMask(ReadOnlySpan<char> roleName, out TMask denyMask, string? tenantId = null);

   /// <summary>Resolves the bitwise union of all <paramref name="roleNames"/> for <paramref name="tenantId"/>.</summary>
   public TMask ResolveRoles(ReadOnlySpan<string> roleNames, string? tenantId = null);

   /// <summary>
   /// Resolves both the bitwise union of allowed permissions and the bitwise union of explicit role denies across all <paramref name="roleNames"/>.
   /// </summary>
   public void ResolveRolesWithDenies(
      ReadOnlySpan<string> roleNames,
      out TMask grantedMask,
      out TMask explicitDenyMask,
      string? tenantId = null);

   /// <summary>Sets or overrides a role's allow and optional explicit-deny bitmasks globally or for a specific tenant.</summary>
   public void SetRole(string roleName, TMask mask, string? tenantId = null, TMask explicitDenyMask = default);

   /// <summary>Removes a dynamic role override globally or for a specific tenant.</summary>
   public bool RemoveRole(string roleName, string? tenantId = null);
}
