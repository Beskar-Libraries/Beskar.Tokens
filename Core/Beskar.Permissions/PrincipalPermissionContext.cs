using System.Runtime.CompilerServices;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions;

/// <summary>
/// Lightweight immutable permission context bound to an authenticated caller for repeated O(1), 0-byte checks.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public readonly struct PrincipalPermissionContext<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets an unauthenticated anonymous permission context.</summary>
   public static PrincipalPermissionContext<TMask> Anonymous => default;

   /// <summary>Initializes an authenticated <see cref="PrincipalPermissionContext{TMask}"/>.</summary>
   public PrincipalPermissionContext(
      string subjectId,
      string? tenantId,
      TMask grantedMask,
      TMask explicitDenyMask = default,
      bool hasScopeAttenuation = false,
      TMask scopeAttenuationMask = default,
      DateTimeOffset? mfaVerifiedAtUtc = null,
      bool expandImplications = true)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(subjectId);

      IsAuthenticated = true;
      SubjectId = subjectId;
      TenantId = tenantId;
      GrantedMask = grantedMask;
      ExplicitDenyMask = explicitDenyMask;
      HasScopeAttenuation = hasScopeAttenuation;
      ScopeAttenuationMask = scopeAttenuationMask;
      MfaVerifiedAtUtc = mfaVerifiedAtUtc;
      ExpandImplications = expandImplications;
   }

   /// <summary>Gets whether the caller is authenticated.</summary>
   public bool IsAuthenticated { get; }

   /// <summary>Gets the caller subject identifier.</summary>
   public string? SubjectId { get; }

   /// <summary>Gets the caller tenant identifier.</summary>
   public string? TenantId { get; }

   /// <summary>Gets the granted permission mask (roles plus direct grants).</summary>
   public TMask GrantedMask { get; }

   /// <summary>Gets explicitly denied permissions.</summary>
   public TMask ExplicitDenyMask { get; }

   /// <summary>Gets whether a credential or API-key scope attenuation ceiling applies.</summary>
   public bool HasScopeAttenuation { get; }

   /// <summary>Gets the credential or API-key scope attenuation ceiling.</summary>
   public TMask ScopeAttenuationMask { get; }

   /// <summary>Gets the UTC timestamp of the caller's most recent MFA verification.</summary>
   public DateTimeOffset? MfaVerifiedAtUtc { get; }

   /// <summary>Gets whether compile-time implications are expanded during evaluation.</summary>
   public bool ExpandImplications { get; }

   /// <summary>Creates a <see cref="PermissionEvaluationRequest{TMask}"/> for the given requirement.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionEvaluationRequest<TMask> CreateRequest(
      TMask requiredMask,
      PermissionCheckMode mode = PermissionCheckMode.All,
      string? targetTenantId = null,
      bool requireMfa = false,
      TimeSpan? maxMfaAge = null,
      string? resource = null,
      string? action = null)
      => new()
      {
         IsAuthenticated = IsAuthenticated,
         SubjectId = SubjectId,
         TenantId = TenantId,
         TargetTenantId = targetTenantId,
         GrantedMask = GrantedMask,
         ExplicitDenyMask = ExplicitDenyMask,
         ScopeAttenuationMask = ScopeAttenuationMask,
         HasScopeAttenuation = HasScopeAttenuation,
         RequiredMask = requiredMask,
         Mode = mode,
         ExpandImplications = ExpandImplications,
         RequireMfa = requireMfa,
         MaxMfaAge = maxMfaAge,
         MfaVerifiedAtUtc = MfaVerifiedAtUtc,
         Resource = resource,
         Action = action
      };
}
