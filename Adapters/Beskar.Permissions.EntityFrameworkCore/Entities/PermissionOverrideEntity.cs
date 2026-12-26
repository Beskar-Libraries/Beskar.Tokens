namespace Beskar.Permissions.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted database row storing per-subject or per-group runtime permission bitmask grants and explicit denies at a specific scope.
/// </summary>
public sealed class PermissionOverrideEntity
{
   /// <summary>Gets or sets the deterministic SHA-256 ordinal key hash used as the primary key.</summary>
   public string KeyHash { get; set; } = string.Empty;

   /// <summary>Gets or sets the logical permission set identifier (for example <c>"ProjectPermission"</c>).</summary>
   public string PermissionSet { get; set; } = string.Empty;

   /// <summary>Gets or sets the tenant identifier (<see cref="string.Empty"/> for single-tenant).</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the principal kind (<c>0</c> = Subject, <c>1</c> = Group).</summary>
   public byte PrincipalKind { get; set; }

   /// <summary>Gets or sets the subject or group identifier.</summary>
   public string PrincipalId { get; set; } = string.Empty;

   /// <summary>Gets or sets the canonical <c>PermissionScope</c> key (<see cref="string.Empty"/> for global).</summary>
   public string ScopeKey { get; set; } = string.Empty;

   /// <summary>Gets or sets the compact bitmask string of additional granted permissions.</summary>
   public string AllowMaskCompact { get; set; } = string.Empty;

   /// <summary>Gets or sets the compact bitmask string of explicitly denied permissions.</summary>
   public string DenyMaskCompact { get; set; } = string.Empty;

   /// <summary>Gets or sets an optional human-readable reason or audit ticket identifier for this override.</summary>
   public string? Reason { get; set; }

   /// <summary>Gets or sets the UTC timestamp in ticks when this override was last updated.</summary>
   public long UpdatedAtUtcTicks { get; set; }

   /// <summary>Gets or sets the optional UTC expiration timestamp in ticks for just-in-time grants/restrictions.</summary>
   public long? ExpiresAtUtcTicks { get; set; }
}
