using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Input model for hierarchical, scoped authorization evaluation combining token claims,
/// team/group memberships, shared role definitions, and runtime/DB subject and group overrides.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public sealed record ScopedPermissionEvaluationRequest<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets or initializes whether the caller is authenticated.</summary>
   public bool IsAuthenticated { get; init; } = true;

   /// <summary>Gets or initializes the authenticated subject identifier.</summary>
   public string? SubjectId { get; init; }

   /// <summary>Gets or initializes an optional session or token identifier (<c>jti</c>) used to match session-bound MFA elevations.</summary>
   public string? SessionId { get; init; }

   /// <summary>Gets or initializes the caller's tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets or initializes the target resource's tenant identifier for strict cross-tenant isolation.</summary>
   public string? TargetTenantId { get; init; }

   /// <summary>
   /// Gets or initializes the ordered scope hierarchy to evaluate (for example <c>[Global, Organization("acme"), Project("apollo")]</c>).
   /// Defaults to <see cref="PermissionScope.Global"/> when empty.
   /// </summary>
   public PermissionScope[] ScopeHierarchy { get; init; } = [PermissionScope.Global];

   /// <summary>Gets or initializes the required permission bitmask.</summary>
   public TMask RequiredMask { get; init; }

   /// <summary>Gets or initializes the matching mode (<see cref="PermissionCheckMode.All"/>, <see cref="PermissionCheckMode.Any"/>, or <see cref="PermissionCheckMode.None"/>).</summary>
   public PermissionCheckMode Mode { get; init; } = PermissionCheckMode.All;

   /// <summary>Gets or initializes optional role names carried directly in the caller's token.</summary>
   public string[] TokenRoles { get; init; } = [];

   /// <summary>Gets or initializes optional credential scope strings used for attenuation ceilings (for example OAuth2 or API key scopes).</summary>
   public string[] TokenScopes { get; init; } = [];

   /// <summary>Gets or initializes an optional embedded permission bitmask carried in the credential.</summary>
   public TMask? EmbeddedPermissionMask { get; init; }

   /// <summary>Gets or initializes optional direct grants supplied by the caller.</summary>
   public TMask DirectGrants { get; init; }

   /// <summary>Gets or initializes optional explicit denies supplied by the caller.</summary>
   public TMask DirectDenies { get; init; }

   /// <summary>Gets or initializes whether <see cref="TokenScopes"/> attenuate effective permissions when non-empty.</summary>
   public bool AttenuateByTokenScopes { get; init; } = true;

   /// <summary>
   /// Gets or initializes whether <see cref="TokenScopes"/> may be promoted into direct grants for scope-only credentials
   /// carrying no roles, overrides, direct grants, or embedded permission mask. Defaults to <see langword="false"/> so
   /// scopes act strictly as an attenuation ceiling unless explicitly opted in.
   /// </summary>
   public bool TreatTokenScopesAsGrants { get; init; }

   /// <summary>
   /// Gets or initializes whether directory/database role memberships, overrides, and subject-wide MFA elevations
   /// should be resolved for <see cref="SubjectId"/> (defaults to <see langword="true"/>; set to <see langword="false"/>
   /// for capability-bounded credentials such as API keys so they cannot inherit owner privileges).
   /// </summary>
   public bool ResolveSubjectDirectoryPermissions { get; init; } = true;

   /// <summary>Gets or initializes whether compile-time permission implications should be expanded.</summary>
   public bool ExpandImplications { get; init; } = true;

   /// <summary>Gets or initializes whether step-up MFA is required.</summary>
   public bool RequireMfa { get; init; }

   /// <summary>Gets or initializes the maximum allowed age of the caller's MFA verification.</summary>
   public TimeSpan? MaxMfaAge { get; init; }

   /// <summary>Gets or initializes when the caller last completed MFA verification.</summary>
   public DateTimeOffset? MfaVerifiedAtUtc { get; init; }

   /// <summary>Gets or initializes an optional resource identifier for audit logging.</summary>
   public string? Resource { get; init; }

   /// <summary>Gets or initializes an optional action verb for audit logging.</summary>
   public string? Action { get; init; }
}
