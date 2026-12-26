using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Captures all inputs required for an O(1) bitmask authorization evaluation with explicit Deny precedence,
/// credential scope attenuation, tenant isolation, and optional step-up MFA freshness enforcement.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public readonly record struct PermissionEvaluationRequest<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets or sets whether the caller is authenticated.</summary>
   public bool IsAuthenticated { get; init; }

   /// <summary>Gets or sets the caller subject identifier.</summary>
   public string? SubjectId { get; init; }

   /// <summary>Gets or sets the caller tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets or sets the target resource tenant identifier (enforced when non-empty).</summary>
   public string? TargetTenantId { get; init; }

   /// <summary>Gets or sets the union of role-based and direct permission grants.</summary>
   public TMask GrantedMask { get; init; }

   /// <summary>Gets or sets explicitly denied permissions that always override grants.</summary>
   public TMask ExplicitDenyMask { get; init; }

   /// <summary>Gets or sets the optional credential or API-key scope ceiling.</summary>
   public TMask ScopeAttenuationMask { get; init; }

   /// <summary>Gets or sets whether <see cref="ScopeAttenuationMask"/> is applied to intersect the effective mask.</summary>
   public bool HasScopeAttenuation { get; init; }

   /// <summary>Gets or sets the required (or forbidden, under <see cref="PermissionCheckMode.None"/>) permission mask.</summary>
   public TMask RequiredMask { get; init; }

   /// <summary>Gets or sets the matching mode (<see cref="PermissionCheckMode.All"/>, <see cref="PermissionCheckMode.Any"/>, or <see cref="PermissionCheckMode.None"/>).</summary>
   public PermissionCheckMode Mode { get; init; }

   /// <summary>Gets or sets whether compile-time permission implications are expanded on <see cref="GrantedMask"/> before subtracting denies.</summary>
   public bool ExpandImplications { get; init; }

   /// <summary>Gets or sets whether the operation requires an authenticated MFA session.</summary>
   public bool RequireMfa { get; init; }

   /// <summary>Gets or sets the maximum allowed age since the caller's last MFA verification.</summary>
   public TimeSpan? MaxMfaAge { get; init; }

   /// <summary>Gets or sets the UTC timestamp when the caller last completed MFA.</summary>
   public DateTimeOffset? MfaVerifiedAtUtc { get; init; }

   /// <summary>Gets or sets the optional UTC expiration timestamp of the step-up MFA elevation supplying <see cref="MfaVerifiedAtUtc"/>.</summary>
   public DateTimeOffset? MfaElevationExpiresAtUtc { get; init; }

   /// <summary>Gets or sets an optional resource label for audit reporting.</summary>
   public string? Resource { get; init; }

   /// <summary>Gets or sets an optional action label for audit reporting.</summary>
   public string? Action { get; init; }
}
