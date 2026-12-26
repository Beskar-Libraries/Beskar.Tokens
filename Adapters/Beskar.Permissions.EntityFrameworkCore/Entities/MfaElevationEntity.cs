namespace Beskar.Permissions.EntityFrameworkCore.Entities;

/// <summary>
/// Persisted server-side step-up MFA elevation window scoped by tenant, subject, optional session token, and scope.
/// </summary>
public sealed class MfaElevationEntity
{
   /// <summary>Gets or sets the deterministic SHA-256 ordinal key hash used as the primary key.</summary>
   public string KeyHash { get; set; } = string.Empty;

   /// <summary>Gets or sets the tenant identifier (<see cref="string.Empty"/> for global/unscoped tenant).</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the elevated subject identifier.</summary>
   public string SubjectId { get; set; } = string.Empty;

   /// <summary>Gets or sets the bound session or token identifier (<see cref="string.Empty"/> for subject-wide elevation).</summary>
   public string SessionId { get; set; } = string.Empty;

   /// <summary>Gets or sets the canonical <c>PermissionScope</c> key (<see cref="string.Empty"/> for global).</summary>
   public string ScopeKey { get; set; } = string.Empty;

   /// <summary>Gets or sets the authentication method that established this elevation (for example <c>"totp"</c> or <c>"recovery"</c>).</summary>
   public string? Method { get; set; }

   /// <summary>Gets or sets the UTC ticks when MFA verification completed.</summary>
   public long VerifiedAtUtcTicks { get; set; }

   /// <summary>Gets or sets the UTC ticks when this elevation window expires.</summary>
   public long ExpiresAtUtcTicks { get; set; }
}
