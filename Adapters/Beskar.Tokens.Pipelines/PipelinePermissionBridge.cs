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
      bool attenuateByTokenScopes = true,
      bool treatTokenScopesAsGrants = false)
      where TMask : struct, IPermissionMask<TMask>
   {
      ArgumentNullException.ThrowIfNull(principal);
      ArgumentNullException.ThrowIfNull(catalog);
      ArgumentNullException.ThrowIfNull(roleStore);

      if (!principal.IsAuthenticated)
      {
         return PrincipalPermissionContext<TMask>.Anonymous;
      }

      if (!string.IsNullOrEmpty(principal.TenantId) && !IsValidTenantIdentifier(principal.TenantId))
      {
         return PrincipalPermissionContext<TMask>.Anonymous;
      }

      var isApiKey = PipelinePrincipalOrigin.IsApiKey(principal);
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
         return PrincipalPermissionContext<TMask>.Anonymous;
      }

      TMask granted;
      TMask combinedDenies;
      DateTimeOffset? effectiveMfa;

      if (isApiKey)
      {
         granted = hasEmbeddedMask
            ? embeddedMask
            : hasExplicitScopes
               ? scopeMask
               : TMask.Empty;
         combinedDenies = explicitDenies;
         effectiveMfa = null;
      }
      else
      {
         roleStore.ResolveRolesWithDenies(principal.Roles.Span, out var roleMask, out var roleDenies, principal.TenantId);
         combinedDenies = explicitDenies.Union(roleDenies);
         granted = roleMask.Union(directGrants);

         if (hasEmbeddedMask)
         {
            granted = granted.Union(embeddedMask);
         }
         else if (treatTokenScopesAsGrants
            && attenuateByTokenScopes
            && hasExplicitScopes
            && principal.Roles.IsEmpty
            && granted.IsEmpty)
         {
            granted = scopeMask;
         }

         effectiveMfa = mfaVerifiedAtUtc;
      }

      var applyAttenuation = (isApiKey || attenuateByTokenScopes) && hasExplicitScopes;

      return new PrincipalPermissionContext<TMask>(
         principal.UserId,
         principal.TenantId,
         granted,
         combinedDenies,
         hasScopeAttenuation: applyAttenuation,
         scopeAttenuationMask: scopeMask,
         mfaVerifiedAtUtc: effectiveMfa);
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
         DateTimeOffset? mfaVerifiedAtUtc = null,
         bool treatTokenScopesAsGrants = false)
      {
         ArgumentNullException.ThrowIfNull(engine);
         ArgumentNullException.ThrowIfNull(principal);
         ArgumentNullException.ThrowIfNull(roleStore);

         if (principal.IsAuthenticated
            && !string.IsNullOrEmpty(principal.TenantId)
            && !IsValidTenantIdentifier(principal.TenantId))
         {
            var invalidTenantReq = new PermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = true,
               SubjectId = principal.UserId,
               TenantId = principal.TenantId,
               TargetTenantId = CreateForcedTenantMismatchTarget(principal.TenantId),
               GrantedMask = TMask.Empty,
               ExplicitDenyMask = explicitDenies,
               RequiredMask = requiredMask,
               Mode = mode
            };

            return engine.Evaluate(in invalidTenantReq);
         }

         if (principal.IsAuthenticated && HasMalformedEmbeddedMask<TMask>(principal.Scopes.Span))
         {
            var malformedReq = new PermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = true,
               SubjectId = principal.UserId,
               TenantId = principal.TenantId,
               TargetTenantId = targetTenantId,
               GrantedMask = TMask.Empty,
               ExplicitDenyMask = explicitDenies,
               RequiredMask = requiredMask,
               Mode = PermissionCheckMode.All
            };

            return engine.Evaluate(in malformedReq);
         }

         var ctx = ToPermissionContext(
            principal,
            engine.Catalog,
            roleStore,
            explicitDenies: explicitDenies,
            mfaVerifiedAtUtc: mfaVerifiedAtUtc,
            treatTokenScopesAsGrants: treatTokenScopesAsGrants);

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
         CancellationToken ct = default,
         bool treatTokenScopesAsGrants = false)
      {
         ArgumentNullException.ThrowIfNull(evaluator);
         ArgumentNullException.ThrowIfNull(principal);

         var isApiKey = PipelinePrincipalOrigin.IsApiKey(principal);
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

         if (!principal.IsAuthenticated)
         {
            return evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = false,
               SubjectId = principal.UserId,
               TenantId = principal.TenantId,
               TargetTenantId = targetTenantId,
               ScopeHierarchy = scopeHierarchy is { Length: > 0 } ? scopeHierarchy : [PermissionScope.Global],
               RequiredMask = requiredMask,
               Mode = mode,
               ResolveSubjectDirectoryPermissions = false,
               Resource = resource,
               Action = action
            }, ct);
         }

         if (malformedEmbedded)
         {
            return evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = true,
               SubjectId = principal.UserId,
               SessionId = principal.TokenId,
               TenantId = principal.TenantId,
               TargetTenantId = targetTenantId,
               ScopeHierarchy = scopeHierarchy is { Length: > 0 } ? scopeHierarchy : [PermissionScope.Global],
               RequiredMask = requiredMask,
               Mode = PermissionCheckMode.All,
               DirectDenies = explicitDenies,
               ResolveSubjectDirectoryPermissions = false,
               Resource = resource,
               Action = action
            }, ct);
         }

         var effectiveScopes = cleanScopes is null ? [] : cleanScopes.ToArray();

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
            TokenRoles = isApiKey || principal.Roles.IsEmpty ? [] : [.. principal.Roles.Span],
            TokenScopes = effectiveScopes,
            EmbeddedPermissionMask = embeddedMask,
            DirectDenies = explicitDenies,
            AttenuateByTokenScopes = isApiKey || attenuateByTokenScopes,
            TreatTokenScopesAsGrants = isApiKey ? !embeddedMask.HasValue : treatTokenScopesAsGrants,
            ResolveSubjectDirectoryPermissions = !isApiKey,
            RequireMfa = requireMfa,
            MaxMfaAge = maxMfaAge,
            MfaVerifiedAtUtc = isApiKey ? null : mfaVerifiedAtUtc,
            Resource = resource,
            Action = action
         }, ct);
      }
   }

   private static bool HasMalformedEmbeddedMask<TMask>(ReadOnlySpan<string> scopes)
      where TMask : struct, IPermissionMask<TMask>
   {
      var seenMask = false;

      for (var i = 0; i < scopes.Length; i++)
      {
         var scope = scopes[i];

         if (string.IsNullOrEmpty(scope)
            || !scope.StartsWith(CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix, StringComparison.OrdinalIgnoreCase))
         {
            continue;
         }

         if (seenMask)
         {
            return true;
         }

         var rawMask = scope.AsSpan(CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix.Length);

         if (!TMask.TryParse(rawMask, CultureInfo.InvariantCulture, out _))
         {
            return true;
         }

         seenMask = true;
      }

      return false;
   }

   private static string CreateForcedTenantMismatchTarget(string? actualTenantId)
      => string.Equals(actualTenantId, "__invalid_tenant__", StringComparison.Ordinal)
         ? "__invalid_tenant_alt__"
         : "__invalid_tenant__";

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
