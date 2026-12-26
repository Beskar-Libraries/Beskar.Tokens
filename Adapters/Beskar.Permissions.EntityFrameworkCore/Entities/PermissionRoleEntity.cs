namespace Beskar.Permissions.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted database row storing a dynamic or tenant-overridden role's allow and explicit-deny compact bitmasks.
/// </summary>
public sealed class PermissionRoleEntity
{
   /// <summary>Gets or sets the deterministic SHA-256 ordinal key hash used as the primary key.</summary>
   public string KeyHash { get; set; } = string.Empty;

   /// <summary>Gets or sets the logical permission set identifier (for example <c>"ProjectPermission"</c>).</summary>
   public string PermissionSet { get; set; } = string.Empty;

   /// <summary>Gets or sets the tenant identifier (<see cref="string.Empty"/> for global roles).</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the case-insensitive role name.</summary>
   public string RoleName { get; set; } = string.Empty;

   /// <summary>Gets or sets the canonical uppercase/normalized role key used for case-insensitive uniqueness.</summary>
   public string NormalizedRoleName { get; set; } = string.Empty;

   /// <summary>Gets or sets the compact bitmask string of allowed permissions.</summary>
   public string AllowMaskCompact { get; set; } = string.Empty;

   /// <summary>Gets or sets the compact bitmask string of explicitly denied permissions.</summary>
   public string DenyMaskCompact { get; set; } = string.Empty;

   /// <summary>Gets or sets the UTC timestamp in ticks when this role definition was last updated.</summary>
   public long UpdatedAtUtcTicks { get; set; }
}
