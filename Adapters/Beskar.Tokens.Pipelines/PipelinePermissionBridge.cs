using System.Globalization;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Pipelines.Contracts.Models;

namespace Beskar.Tokens.Pipelines;

/// <summary>
/// Bridges a <see cref="PipelinePrincipal"/> into compiled <c>Beskar.Permissions</c> O(1) bitmask authorization checks.
/// </summary>
public static class PipelinePermissionBridge
{
   /// <summary>
   /// Builds a <see cref="PrincipalPermissionContext{TMask}"/> from <paramref name="principal"/> by resolving assigned roles,
   /// embedded compact <c>prm:</c> masks, and credential scope attenuation ceilings.
   /// </summary>
   public static PrincipalPermissionContext<TMask> ToPermissionContext<TMask>(
      PipelinePrincipal principal,
      IPermissionCatalog<TMask> catalog,
      IRolePermissionStore<TMask> roleStore,
      TMask directGrants = default,
      TMask explicitDenies = default,
      DateTimeOffset? mfaVerifiedAtUtc = null,
      bool attenuateByTokenScopes = true)
      where TMask : struct, IPermissionMask<TMask>
   {
      ArgumentNullException.ThrowIfNull(principal);
      ArgumentNullException.ThrowIfNull(catalog);
      ArgumentNullException.ThrowIfNull(roleStore);

      if (!principal.IsAuthenticated)
      {
         return PrincipalPermissionContext<TMask>.Anonymous;
      }

      roleStore.ResolveRolesWithDenies(principal.Roles.Span, out var roleMask, out var roleDenies, principal.TenantId);
      var combinedDenies = explicitDenies.Union(roleDenies);
      var scopeMask = TMask.Empty;
      var hasEmbeddedMask = false;
      var hasMalformedEmbeddedMask = false;
      var embeddedMask = TMask.Empty;
      var scopes = principal.Scopes.Span;
      var hasExplicitScopes = false;

      for (var i = 0; i < scopes.Length; i++)
      {
         var scope = scopes[i];

         if (string.IsNullOrEmpty(scope))
         {
            continue;
         }

         if (scope.StartsWith(CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix, StringComparison.OrdinalIgnoreCase))
         {
            if (hasEmbeddedMask)
            {
               hasMalformedEmbeddedMask = true;
               continue;
            }

            var rawMask = scope.AsSpan(CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix.Length);

            if (TMask.TryParse(rawMask, CultureInfo.InvariantCulture, out var parsedMask))
            {
               embeddedMask = parsedMask;
               hasEmbeddedMask = true;
            }
            else
            {
               hasMalformedEmbeddedMask = true;
            }
         }
         else
         {
            hasExplicitScopes = true;

            if (catalog.TryParseScope(scope.AsSpan(), out var parsedScope))
            {
               scopeMask = scopeMask.Union(parsedScope);
            }
         }
      }

      if (hasMalformedEmbeddedMask)
      {
         return new PrincipalPermissionContext<TMask>(
            principal.UserId,
            principal.TenantId,
            TMask.Empty,
            combinedDenies,
            hasScopeAttenuation: true,
            scopeAttenuationMask: TMask.Empty,
            mfaVerifiedAtUtc: mfaVerifiedAtUtc);
      }

      var granted = roleMask.Union(directGrants);

      if (hasEmbeddedMask)
      {
         granted = granted.Union(embeddedMask);
      }
      else if (roleMask.IsEmpty && directGrants.IsEmpty && hasExplicitScopes)
      {
         granted = scopeMask;
      }

      var applyAttenuation = attenuateByTokenScopes && hasExplicitScopes;

      return new PrincipalPermissionContext<TMask>(
         principal.UserId,
         principal.TenantId,
         granted,
         combinedDenies,
         hasScopeAttenuation: applyAttenuation,
         scopeAttenuationMask: scopeMask,
         mfaVerifiedAtUtc: mfaVerifiedAtUtc);
   }

   extension<TMask>(PermissionPolicyEngine<TMask> engine)
      where TMask : struct, IPermissionMask<TMask>
   {
      /// <summary>Evaluates a <see cref="PipelinePrincipal"/> against <paramref name="requiredMask"/> in O(1) bitmask time.</summary>
      public PermissionEvaluationResult<TMask> Evaluate(
         PipelinePrincipal principal,
         IRolePermissionStore<TMask> roleStore,
         TMask requiredMask,
         PermissionCheckMode mode = PermissionCheckMode.All,
         string? targetTenantId = null,
         TMask explicitDenies = default,
         bool requireMfa = false,
         TimeSpan? maxMfaAge = null,
         DateTimeOffset? mfaVerifiedAtUtc = null)
      {
         var ctx = ToPermissionContext(
            principal,
            engine.Catalog,
            roleStore,
            explicitDenies: explicitDenies,
            mfaVerifiedAtUtc: mfaVerifiedAtUtc);

         var request = ctx.CreateRequest(requiredMask, mode, targetTenantId, requireMfa, maxMfaAge);
         return engine.Evaluate(in request);
      }
   }

   extension<TMask>(IScopedPermissionEvaluator<TMask> evaluator)
      where TMask : struct, IPermissionMask<TMask>
   {
      /// <summary>
      /// Evaluates a <see cref="PipelinePrincipal"/> across hierarchical scopes (for example organization, team, and project),
      /// resolving team/group memberships, shared roles, runtime/DB overrides, and session-bound step-up MFA elevations.
      /// </summary>
      public ValueTask<PermissionEvaluationResult<TMask>> EvaluateAsync(
         PipelinePrincipal principal,
         TMask requiredMask,
         PermissionScope[]? scopeHierarchy = null,
         PermissionCheckMode mode = PermissionCheckMode.All,
         string? targetTenantId = null,
         TMask explicitDenies = default,
         bool requireMfa = false,
         TimeSpan? maxMfaAge = null,
         DateTimeOffset? mfaVerifiedAtUtc = null,
         bool attenuateByTokenScopes = true,
         string? resource = null,
         string? action = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(evaluator);
         ArgumentNullException.ThrowIfNull(principal);

         var scopesSpan = principal.Scopes.Span;
         List<string>? cleanScopes = null;
         TMask? embeddedMask = null;
         var malformedEmbedded = false;

         for (var i = 0; i < scopesSpan.Length; i++)
         {
            var s = scopesSpan[i];

            if (string.IsNullOrEmpty(s))
            {
               continue;
            }

            if (s.StartsWith(CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix, StringComparison.OrdinalIgnoreCase))
            {
               if (embeddedMask.HasValue)
               {
                  malformedEmbedded = true;
                  continue;
               }

               var raw = s.AsSpan(CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix.Length);

               if (TMask.TryParse(raw, CultureInfo.InvariantCulture, out var parsed))
               {
                  embeddedMask = parsed;
               }
               else
               {
                  malformedEmbedded = true;
               }
            }
            else
            {
               cleanScopes ??= new List<string>(scopesSpan.Length);
               cleanScopes.Add(s);
            }
         }

         if (malformedEmbedded)
         {
            return evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = principal.IsAuthenticated,
               SubjectId = principal.UserId,
               SessionId = principal.TokenId,
               TenantId = principal.TenantId,
               TargetTenantId = targetTenantId,
               ScopeHierarchy = scopeHierarchy is { Length: > 0 } ? scopeHierarchy : [PermissionScope.Global],
               RequiredMask = requiredMask,
               Mode = mode,
               TokenScopes = ["__invalid_embedded_mask__"],
               AttenuateByTokenScopes = true,
               DirectDenies = explicitDenies,
               RequireMfa = requireMfa,
               MaxMfaAge = maxMfaAge,
               MfaVerifiedAtUtc = mfaVerifiedAtUtc,
               Resource = resource,
               Action = action
            }, ct);
         }

         return evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<TMask>
         {
            IsAuthenticated = principal.IsAuthenticated,
            SubjectId = principal.UserId,
            SessionId = principal.TokenId,
            TenantId = principal.TenantId,
            TargetTenantId = targetTenantId,
            ScopeHierarchy = scopeHierarchy is { Length: > 0 } ? scopeHierarchy : [PermissionScope.Global],
            RequiredMask = requiredMask,
            Mode = mode,
            TokenRoles = principal.Roles.IsEmpty ? [] : [.. principal.Roles.Span],
            TokenScopes = cleanScopes is null ? [] : [.. cleanScopes],
            EmbeddedPermissionMask = embeddedMask,
            DirectDenies = explicitDenies,
            AttenuateByTokenScopes = attenuateByTokenScopes,
            RequireMfa = requireMfa,
            MaxMfaAge = maxMfaAge,
            MfaVerifiedAtUtc = mfaVerifiedAtUtc,
            Resource = resource,
            Action = action
         }, ct);
      }
   }
}
