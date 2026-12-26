namespace Beskar.Permissions.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted database row representing a team, security group, or project-local group with optional parent inheritance.
/// </summary>
public sealed class PermissionGroupEntity
{
   /// <summary>Gets or sets the deterministic SHA-256 ordinal key hash used as the primary key.</summary>
   public string KeyHash { get; set; } = string.Empty;

   /// <summary>Gets or sets the tenant identifier (<see cref="string.Empty"/> for unscoped/single-tenant).</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the unique group/team identifier within the tenant.</summary>
   public string GroupId { get; set; } = string.Empty;

   /// <summary>Gets or sets the human-readable display name.</summary>
   public string DisplayName { get; set; } = string.Empty;

   /// <summary>Gets or sets the canonical <c>PermissionScope</c> key (<see cref="string.Empty"/> for global teams).</summary>
   public string ScopeKey { get; set; } = string.Empty;

   /// <summary>Gets or sets the optional parent group identifier for hierarchical group inheritance.</summary>
   public string? ParentGroupId { get; set; }

   /// <summary>Gets or sets the UTC creation timestamp in ticks.</summary>
   public long CreatedAtUtcTicks { get; set; }
}
