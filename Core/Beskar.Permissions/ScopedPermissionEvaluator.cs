using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions;

/// <summary>
/// Hierarchical, scoped authorization evaluator composing <see cref="IPermissionMembershipStore"/> (teams and project groups),
/// <see cref="IRolePermissionStore{TMask}"/> (compile-time and runtime role definitions),
/// <see cref="ISubjectPermissionOverrideStore{TMask}"/> (per-subject and per-group DB overrides),
/// and <see cref="PermissionPolicyEngine{TMask}"/> (O(1) bitmask checks, explicit deny precedence, scope attenuation, MFA, and audit).
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public sealed class ScopedPermissionEvaluator<TMask> : IScopedPermissionEvaluator<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   private readonly PermissionPolicyEngine<TMask> _policyEngine;
   private readonly IRolePermissionStore<TMask> _roleStore;
   private readonly IPermissionMembershipStore? _membershipStore;
   private readonly ISubjectPermissionOverrideStore<TMask>? _overrideStore;
   private readonly IMfaElevationStore? _elevationStore;

   /// <summary>Initializes a new <see cref="ScopedPermissionEvaluator{TMask}"/>.</summary>
   public ScopedPermissionEvaluator(
      PermissionPolicyEngine<TMask> policyEngine,
      IRolePermissionStore<TMask> roleStore,
      IPermissionMembershipStore? membershipStore = null,
      ISubjectPermissionOverrideStore<TMask>? overrideStore = null,
      IMfaElevationStore? elevationStore = null)
   {
      ArgumentNullException.ThrowIfNull(policyEngine);
      ArgumentNullException.ThrowIfNull(roleStore);

      _policyEngine = policyEngine;
      _roleStore = roleStore;
      _membershipStore = membershipStore;
      _overrideStore = overrideStore;
      _elevationStore = elevationStore;

      if (membershipStore is InMemoryPermissionMembershipStore inMemoryMemberships
         && overrideStore is IPermissionGroupDeletionHandler deletionHandler)
      {
         inMemoryMemberships.RegisterWeakGroupDeletionHandler(deletionHandler);
      }
   }

   /// <inheritdoc />
   public IPermissionCatalog<TMask> Catalog => _policyEngine.Catalog;

   /// <inheritdoc />
   public async ValueTask<PermissionEvaluationResult<TMask>> EvaluateAsync(
      ScopedPermissionEvaluationRequest<TMask> request,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(request);

      var evalReq = await BuildEvaluationRequestAsync(request, ct).ConfigureAwait(false);
      return _policyEngine.Evaluate(in evalReq);
   }

   /// <inheritdoc />
   public async ValueTask<PermissionEvaluationResult<TMask>> EvaluateWithConditionAsync<TContext>(
      ScopedPermissionEvaluationRequest<TMask> request,
      TContext context,
      IPermissionCondition<TMask, TContext> condition,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(request);
      ArgumentNullException.ThrowIfNull(condition);

      var evalReq = await BuildEvaluationRequestAsync(request, ct).ConfigureAwait(false);
      return _policyEngine.EvaluateWithCondition(in evalReq, context, condition);
   }

   private async ValueTask<PermissionEvaluationRequest<TMask>> BuildEvaluationRequestAsync(
      ScopedPermissionEvaluationRequest<TMask> request,
      CancellationToken ct)
   {
      if (!request.IsAuthenticated)
      {
         return new PermissionEvaluationRequest<TMask>
         {
            IsAuthenticated = false,
            SubjectId = request.SubjectId,
            TenantId = request.TenantId,
            TargetTenantId = request.TargetTenantId,
            RequiredMask = request.RequiredMask,
            Mode = request.Mode,
            Resource = request.Resource,
            Action = request.Action
         };
      }

      if (!string.IsNullOrEmpty(request.TargetTenantId)
         && !string.Equals(request.TenantId, request.TargetTenantId, StringComparison.Ordinal))
      {
         return new PermissionEvaluationRequest<TMask>
         {
            IsAuthenticated = true,
            SubjectId = request.SubjectId,
            TenantId = request.TenantId,
            TargetTenantId = request.TargetTenantId,
            RequiredMask = request.RequiredMask,
            Mode = request.Mode,
            Resource = request.Resource,
            Action = request.Action
         };
      }

      if (!string.IsNullOrEmpty(request.TenantId) && !IsValidTenantIdentifier(request.TenantId))
      {
         var mismatchTarget = string.Equals(request.TenantId, "__invalid_tenant__", StringComparison.Ordinal)
            ? "__invalid_tenant_alt__"
            : "__invalid_tenant__";

         return new PermissionEvaluationRequest<TMask>
         {
            IsAuthenticated = true,
            SubjectId = request.SubjectId,
            TenantId = request.TenantId,
            TargetTenantId = mismatchTarget,
            RequiredMask = request.RequiredMask,
            Mode = request.Mode,
            Resource = request.Resource,
            Action = request.Action
         };
      }

      var scopeHierarchy = request.ScopeHierarchy is { Length: > 0 }
         ? request.ScopeHierarchy
         : [PermissionScope.Global];

      var memberships = request.ResolveSubjectDirectoryPermissions
         && _membershipStore is not null
         && !string.IsNullOrWhiteSpace(request.SubjectId)
         ? await _membershipStore.ResolveMembershipsAsync(request.SubjectId, request.TenantId, scopeHierarchy, ct).ConfigureAwait(false)
         : ResolvedSubjectMemberships.Empty;

      var memberGroups = memberships.GroupIds ?? [];
      var memberRoles = memberships.RoleNames ?? [];

      var tokenRoles = request.TokenRoles ?? [];
      _roleStore.ResolveRolesWithDenies(tokenRoles, out var tokenRoleGrants, out var tokenRoleDenies, request.TenantId);
      _roleStore.ResolveRolesWithDenies(memberRoles, out var memberRoleGrants, out var memberRoleDenies, request.TenantId);

      var overrides = request.ResolveSubjectDirectoryPermissions
         && _overrideStore is not null
         && (!string.IsNullOrWhiteSpace(request.SubjectId) || memberGroups.Length > 0)
         ? await _overrideStore.ResolveOverridesAsync(
            request.SubjectId ?? string.Empty,
            memberGroups,
            request.TenantId,
            scopeHierarchy,
            ct).ConfigureAwait(false)
         : PermissionOverrideResolution<TMask>.Empty;

      var tokenScopes = request.TokenScopes ?? [];
      var hasExplicitScopes = tokenScopes.Length > 0;
      var scopeMask = TMask.Empty;

      for (var i = 0; i < tokenScopes.Length; i++)
      {
         var scopeStr = tokenScopes[i];

         if (!string.IsNullOrEmpty(scopeStr) && _policyEngine.Catalog.TryParseScope(scopeStr.AsSpan(), out var parsed))
         {
            scopeMask = scopeMask.Union(parsed);
         }
      }

      var combinedGrants = tokenRoleGrants
         .Union(memberRoleGrants)
         .Union(overrides.AdditionalGrants)
         .Union(request.DirectGrants);

      if (request.EmbeddedPermissionMask.HasValue)
      {
         combinedGrants = combinedGrants.Union(request.EmbeddedPermissionMask.Value);
      }
      else if (request.TreatTokenScopesAsGrants
         && request.AttenuateByTokenScopes
         && hasExplicitScopes
         && tokenRoles.Length == 0
         && memberRoles.Length == 0
         && combinedGrants.IsEmpty)
      {
         combinedGrants = scopeMask;
      }

      var combinedDenies = tokenRoleDenies
         .Union(memberRoleDenies)
         .Union(overrides.ExplicitDenies)
         .Union(request.DirectDenies);

      var effectiveMfaVerifiedAt = request.MfaVerifiedAtUtc;
      DateTimeOffset? effectiveMfaElevationExpiresAt = null;

      if (request.ResolveSubjectDirectoryPermissions
         && (request.RequireMfa || request.MaxMfaAge.HasValue)
         && _elevationStore is not null
         && !string.IsNullOrWhiteSpace(request.SubjectId))
      {
         var sessionId = string.IsNullOrWhiteSpace(request.SessionId) ? null : request.SessionId;
         var grant = await _elevationStore.GetActiveElevationAsync(
            request.SubjectId,
            request.TenantId,
            sessionId,
            scopeHierarchy,
            ct).ConfigureAwait(false);

         var now = _policyEngine.TimeProvider.GetUtcNow();

         if (grant is not null
            && grant.IsApplicableTo(request.SubjectId, request.TenantId, sessionId, scopeHierarchy, now)
            && (!effectiveMfaVerifiedAt.HasValue || grant.VerifiedAtUtc > effectiveMfaVerifiedAt.Value))
         {
            effectiveMfaVerifiedAt = grant.VerifiedAtUtc;
            effectiveMfaElevationExpiresAt = grant.ExpiresAtUtc;
         }
      }

      return new PermissionEvaluationRequest<TMask>
      {
         IsAuthenticated = true,
         SubjectId = request.SubjectId,
         TenantId = request.TenantId,
         TargetTenantId = request.TargetTenantId,
         GrantedMask = combinedGrants,
         ExplicitDenyMask = combinedDenies,
         HasScopeAttenuation = request.AttenuateByTokenScopes && hasExplicitScopes,
         ScopeAttenuationMask = scopeMask,
         RequiredMask = request.RequiredMask,
         Mode = request.Mode,
         ExpandImplications = request.ExpandImplications,
         RequireMfa = request.RequireMfa,
         MaxMfaAge = request.MaxMfaAge,
         MfaVerifiedAtUtc = effectiveMfaVerifiedAt,
         MfaElevationExpiresAtUtc = effectiveMfaElevationExpiresAt,
         Resource = request.Resource,
         Action = request.Action
      };
   }

   private static bool IsValidTenantIdentifier(string tenantId)
   {
      if (string.IsNullOrWhiteSpace(tenantId) || tenantId.Length > 128)
      {
         return false;
      }

      for (var i = 0; i < tenantId.Length; i++)
      {
         var ch = tenantId[i];

         if (char.IsControl(ch))
         {
            return false;
         }

         if (char.IsHighSurrogate(ch))
         {
            if (i + 1 >= tenantId.Length || !char.IsLowSurrogate(tenantId[i + 1]))
            {
               return false;
            }

            i++;
         }
         else if (char.IsLowSurrogate(ch))
         {
            return false;
         }
      }

      return true;
   }
}
