namespace Beskar.Permissions.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted database row assigning a shared role name to either a subject or a group at a specific scope.
/// </summary>
public sealed class PermissionRoleAssignmentEntity
{
   /// <summary>Gets or sets the deterministic SHA-256 ordinal key hash used as the primary key.</summary>
   public string KeyHash { get; set; } = string.Empty;

   /// <summary>Gets or sets the tenant identifier (<see cref="string.Empty"/> for single-tenant).</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the principal kind (<c>0</c> = Subject, <c>1</c> = Group).</summary>
   public byte PrincipalKind { get; set; }

   /// <summary>Gets or sets the subject or group identifier.</summary>
   public string PrincipalId { get; set; } = string.Empty;

   /// <summary>Gets or sets the canonical <c>PermissionScope</c> key (<see cref="string.Empty"/> for global).</summary>
   public string ScopeKey { get; set; } = string.Empty;

   /// <summary>Gets or sets the assigned role name.</summary>
   public string RoleName { get; set; } = string.Empty;

   /// <summary>Gets or sets the normalized uppercase role name used for composite key uniqueness.</summary>
   public string NormalizedRoleName { get; set; } = string.Empty;

   /// <summary>Gets or sets the UTC timestamp in ticks when the role was assigned.</summary>
   public long AssignedAtUtcTicks { get; set; }

   /// <summary>Gets or sets the optional UTC expiration timestamp in ticks.</summary>
   public long? ExpiresAtUtcTicks { get; set; }
}
