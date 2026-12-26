namespace Beskar.Permissions.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted database row recording a subject's membership in a team or project group with optional expiration.
/// </summary>
public sealed class PermissionGroupMemberEntity
{
   /// <summary>Gets or sets the deterministic SHA-256 ordinal key hash used as the primary key.</summary>
   public string KeyHash { get; set; } = string.Empty;

   /// <summary>Gets or sets the tenant identifier (<see cref="string.Empty"/> for single-tenant).</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the group/team identifier.</summary>
   public string GroupId { get; set; } = string.Empty;

   /// <summary>Gets or sets the member subject identifier.</summary>
   public string SubjectId { get; set; } = string.Empty;

   /// <summary>Gets or sets the UTC timestamp in ticks when the subject joined the group.</summary>
   public long AddedAtUtcTicks { get; set; }

   /// <summary>Gets or sets the optional UTC expiration timestamp in ticks.</summary>
   public long? ExpiresAtUtcTicks { get; set; }
}
