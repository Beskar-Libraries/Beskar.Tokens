using System.Globalization;
using System.Text;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.AspNetCore;

/// <summary>
/// ASP.NET Core extensions for <c>Beskar.Tokens</c> middleware, JWKS endpoint publishing,
/// and zero-allocation O(1) bitmask permission enforcement on Minimal API endpoints.
/// </summary>
public static class BeskarAspNetCoreExtensions
{
   extension(HttpContext httpContext)
   {
      /// <summary>Gets the authenticated <see cref="BeskarAuthContext"/> attached to the current request, or <see cref="BeskarAuthContext.Anonymous"/>.</summary>
      public BeskarAuthContext GetBeskarAuthContext()
      {
         if (httpContext.Items.TryGetValue(BeskarAuthContext.HttpContextItemKey, out var value)
            && value is BeskarAuthContext ctx)
         {
            return ctx;
         }

         return BeskarAuthContext.Anonymous;
      }
   }

   extension(IApplicationBuilder app)
   {
      /// <summary>Registers <see cref="BeskarTokenAuthenticationMiddleware"/> in the HTTP pipeline.</summary>
      public IApplicationBuilder UseBeskarTokens(BeskarTokenAuthOptions? options = null)
      {
         ArgumentNullException.ThrowIfNull(app);
         return options is null
            ? app.UseMiddleware<BeskarTokenAuthenticationMiddleware>()
            : app.UseMiddleware<BeskarTokenAuthenticationMiddleware>(options);
      }
   }

   extension(IEndpointRouteBuilder endpoints)
   {
      /// <summary>Maps an AOT-safe RFC 7517 JWKS endpoint serving all non-revoked asymmetric public keys.</summary>
      public IEndpointConventionBuilder MapBeskarJwks(string pattern = "/.well-known/jwks.json")
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         ArgumentException.ThrowIfNullOrWhiteSpace(pattern);

         return endpoints.MapGet(pattern, static (HttpContext context) =>
         {
            var jwtService = context.RequestServices.GetRequiredService<IJwtTokenService>();
            context.Response.Headers.CacheControl = "public, max-age=300";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.ContentType = "application/jwk-set+json; charset=utf-8";
            return context.Response.WriteAsync(jwtService.ExportJwksJson(), Encoding.UTF8, context.RequestAborted);
         });
      }
   }

   extension(RouteHandlerBuilder builder)
   {
      /// <summary>
      /// Enforces a compile-time O(1) bitmask permission requirement on a Minimal API endpoint
      /// using <see cref="PermissionPolicyEngine{TMask}"/>, <see cref="IRolePermissionStore{TMask}"/>,
      /// optional scoped memberships/overrides, and optional <see cref="IMfaElevationStore"/>.
      /// </summary>
      public RouteHandlerBuilder RequirePermissions<TMask>(
         TMask requiredMask,
         PermissionCheckMode mode = PermissionCheckMode.All,
         bool requireMfa = false,
         TimeSpan? maxMfaAge = null,
         string? resource = null,
         Func<HttpContext, string?>? targetTenantResolver = null,
         Func<HttpContext, PermissionScope[]>? scopeResolver = null,
         bool treatTokenScopesAsGrants = false)
         where TMask : struct, IPermissionMask<TMask>
      {
         ArgumentNullException.ThrowIfNull(builder);

         return builder.AddEndpointFilter((invocationContext, next) =>
            EvaluateEndpointPermissionsAsync(
               invocationContext,
               next,
               requiredMask,
               mode,
               requireMfa,
               maxMfaAge,
               resource,
               targetTenantResolver,
               scopeResolver,
               treatTokenScopesAsGrants));
      }
   }

   extension(RouteGroupBuilder group)
   {
      /// <summary>
      /// Enforces a compile-time O(1) bitmask permission requirement across every endpoint in a Minimal API route group
      /// using <see cref="PermissionPolicyEngine{TMask}"/>, <see cref="IRolePermissionStore{TMask}"/>,
      /// optional scoped memberships/overrides, and optional <see cref="IMfaElevationStore"/>.
      /// </summary>
      public RouteGroupBuilder RequirePermissions<TMask>(
         TMask requiredMask,
         PermissionCheckMode mode = PermissionCheckMode.All,
         bool requireMfa = false,
         TimeSpan? maxMfaAge = null,
         string? resource = null,
         Func<HttpContext, string?>? targetTenantResolver = null,
         Func<HttpContext, PermissionScope[]>? scopeResolver = null,
         bool treatTokenScopesAsGrants = false)
         where TMask : struct, IPermissionMask<TMask>
      {
         ArgumentNullException.ThrowIfNull(group);

         return group.AddEndpointFilter((invocationContext, next) =>
            EvaluateEndpointPermissionsAsync(
               invocationContext,
               next,
               requiredMask,
               mode,
               requireMfa,
               maxMfaAge,
               resource,
               targetTenantResolver,
               scopeResolver,
               treatTokenScopesAsGrants));
      }
   }

   private static async ValueTask<object?> EvaluateEndpointPermissionsAsync<TMask>(
      EndpointFilterInvocationContext invocationContext,
      EndpointFilterDelegate next,
      TMask requiredMask,
      PermissionCheckMode mode,
      bool requireMfa,
      TimeSpan? maxMfaAge,
      string? resource,
      Func<HttpContext, string?>? targetTenantResolver,
      Func<HttpContext, PermissionScope[]>? scopeResolver,
      bool treatTokenScopesAsGrants)
      where TMask : struct, IPermissionMask<TMask>
   {
      var httpContext = invocationContext.HttpContext;
      var auth = httpContext.GetBeskarAuthContext();

      if (!auth.IsAuthenticated)
      {
         httpContext.Response.Headers.WWWAuthenticate = "Bearer";
         httpContext.Response.Headers.CacheControl = "no-store";
         httpContext.Response.Headers.XContentTypeOptions = "nosniff";
         return Results.Text(
            "{\"error\":\"unauthorized\",\"reason\":\"Unauthenticated\"}",
            "application/json; charset=utf-8",
            statusCode: StatusCodes.Status401Unauthorized);
      }

      var engine = httpContext.RequestServices.GetRequiredService<PermissionPolicyEngine<TMask>>();
      var targetTenantId = targetTenantResolver?.Invoke(httpContext);
      var missingResolvedTargetTenant = targetTenantResolver is not null && string.IsNullOrWhiteSpace(targetTenantId);

      if (missingResolvedTargetTenant
         || (!string.IsNullOrEmpty(targetTenantId)
            && !string.Equals(auth.TenantId, targetTenantId, StringComparison.Ordinal)))
      {
         var mismatchTarget = missingResolvedTargetTenant
            ? CreateForcedTenantMismatchTarget(auth.TenantId)
            : targetTenantId;
         var mismatchReq = new PermissionEvaluationRequest<TMask>
         {
            IsAuthenticated = true,
            SubjectId = auth.SubjectId,
            TenantId = auth.TenantId,
            TargetTenantId = mismatchTarget,
            RequiredMask = requiredMask,
            Mode = mode,
            Resource = resource ?? httpContext.Request.Path.Value,
            Action = httpContext.Request.Method
         };

         var mismatchDecision = engine.Evaluate(in mismatchReq);
         return CreateForbiddenResult(httpContext, mismatchDecision.DenyReason);
      }

      if (!string.IsNullOrEmpty(auth.TenantId) && !IsValidTenantIdentifier(auth.TenantId))
      {
         var invalidTenantReq = new PermissionEvaluationRequest<TMask>
         {
            IsAuthenticated = true,
            SubjectId = auth.SubjectId,
            TenantId = auth.TenantId,
            TargetTenantId = CreateForcedTenantMismatchTarget(auth.TenantId),
            RequiredMask = requiredMask,
            Mode = mode,
            Resource = resource ?? httpContext.Request.Path.Value,
            Action = httpContext.Request.Method
         };

         var invalidTenantDecision = engine.Evaluate(in invalidTenantReq);
         return CreateForbiddenResult(httpContext, invalidTenantDecision.DenyReason);
      }

      PermissionScope[] scopeHierarchy;

      if (scopeResolver is not null)
      {
         var resolvedScopes = scopeResolver.Invoke(httpContext);

         if (resolvedScopes is null || resolvedScopes.Length == 0)
         {
            var missingScopeReq = new PermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = true,
               SubjectId = auth.SubjectId,
               TenantId = auth.TenantId,
               TargetTenantId = targetTenantId,
               GrantedMask = TMask.Empty,
               RequiredMask = requiredMask,
               Mode = PermissionCheckMode.All,
               Resource = resource ?? httpContext.Request.Path.Value,
               Action = httpContext.Request.Method
            };

            var missingScopeDecision = engine.Evaluate(in missingScopeReq);
            return CreateForbiddenResult(httpContext, missingScopeDecision.DenyReason);
         }

         scopeHierarchy = resolvedScopes;
      }
      else
      {
         scopeHierarchy = [PermissionScope.Global];
      }

      var hasEmbeddedMask = false;
      var embeddedMask = TMask.Empty;

      if (!string.IsNullOrEmpty(auth.PermissionMaskRaw))
      {
         if (!TMask.TryParse(auth.PermissionMaskRaw.AsSpan(), CultureInfo.InvariantCulture, out embeddedMask))
         {
            var malformedReq = new PermissionEvaluationRequest<TMask>
            {
               IsAuthenticated = true,
               SubjectId = auth.SubjectId,
               TenantId = auth.TenantId,
               TargetTenantId = targetTenantId,
               GrantedMask = TMask.Empty,
               RequiredMask = requiredMask,
               Mode = PermissionCheckMode.All,
               Resource = resource ?? httpContext.Request.Path.Value,
               Action = httpContext.Request.Method
            };

            var malformedDecision = engine.Evaluate(in malformedReq);
            return CreateForbiddenResult(httpContext, malformedDecision.DenyReason);
         }

         hasEmbeddedMask = true;
      }

      var catalog = engine.Catalog;
      var scopes = auth.Scopes ?? [];
      var scopeMask = TMask.Empty;
      var hasScopes = scopes.Length > 0;

      for (var i = 0; i < scopes.Length; i++)
      {
         if (!string.IsNullOrEmpty(scopes[i]) && catalog.TryParseScope(scopes[i].AsSpan(), out var parsed))
         {
            scopeMask = scopeMask.Union(parsed);
         }
      }

      TMask granted;
      TMask combinedDenies;
      DateTimeOffset? effectiveMfaVerifiedAt;
      DateTimeOffset? effectiveMfaElevationExpiresAt = null;

      if (auth.Format == TokenFormat.ApiKey)
      {
         granted = hasEmbeddedMask
            ? embeddedMask
            : hasScopes
               ? scopeMask
               : TMask.Empty;
         combinedDenies = TMask.Empty;
         effectiveMfaVerifiedAt = null;
      }
      else
      {
         var roleStore = httpContext.RequestServices.GetRequiredService<IRolePermissionStore<TMask>>();
         var membershipStore = httpContext.RequestServices.GetService<IPermissionMembershipStore>();
         var overrideStore = httpContext.RequestServices.GetService<ISubjectPermissionOverrideStore<TMask>>();
         var elevationStore = httpContext.RequestServices.GetService<IMfaElevationStore>();

         var roles = auth.Roles ?? [];

         var memberships = membershipStore is not null && !string.IsNullOrWhiteSpace(auth.SubjectId)
            ? await membershipStore.ResolveMembershipsAsync(auth.SubjectId, auth.TenantId, scopeHierarchy, httpContext.RequestAborted).ConfigureAwait(false)
            : ResolvedSubjectMemberships.Empty;

         var memberGroups = memberships.GroupIds ?? [];
         var memberRoles = memberships.RoleNames ?? [];

         roleStore.ResolveRolesWithDenies(roles, out var tokenRoleMask, out var tokenRoleDenies, auth.TenantId);
         roleStore.ResolveRolesWithDenies(memberRoles, out var memberRoleMask, out var memberRoleDenies, auth.TenantId);

         var overrides = overrideStore is not null && (!string.IsNullOrWhiteSpace(auth.SubjectId) || memberGroups.Length > 0)
            ? await overrideStore.ResolveOverridesAsync(
               auth.SubjectId ?? string.Empty,
               memberGroups,
               auth.TenantId,
               scopeHierarchy,
               httpContext.RequestAborted).ConfigureAwait(false)
            : PermissionOverrideResolution<TMask>.Empty;

         granted = tokenRoleMask.Union(memberRoleMask).Union(overrides.AdditionalGrants);
         combinedDenies = tokenRoleDenies.Union(memberRoleDenies).Union(overrides.ExplicitDenies);

         if (hasEmbeddedMask)
         {
            granted = granted.Union(embeddedMask);
         }
         else if (treatTokenScopesAsGrants
            && hasScopes
            && roles.Length == 0
            && memberRoles.Length == 0
            && granted.IsEmpty)
         {
            granted = scopeMask;
         }

         effectiveMfaVerifiedAt = auth.MfaVerifiedAtUtc;

         if ((requireMfa || maxMfaAge.HasValue)
            && elevationStore is not null
            && !string.IsNullOrWhiteSpace(auth.SubjectId))
         {
            var sessionId = string.IsNullOrWhiteSpace(auth.TokenId) ? null : auth.TokenId;
            var grant = await elevationStore.GetActiveElevationAsync(
               auth.SubjectId,
               auth.TenantId,
               sessionId,
               scopeHierarchy,
               httpContext.RequestAborted).ConfigureAwait(false);

            var now = engine.TimeProvider.GetUtcNow();

            if (grant is not null
               && grant.IsApplicableTo(auth.SubjectId, auth.TenantId, sessionId, scopeHierarchy, now)
               && (!effectiveMfaVerifiedAt.HasValue || grant.VerifiedAtUtc > effectiveMfaVerifiedAt.Value))
            {
               effectiveMfaVerifiedAt = grant.VerifiedAtUtc;
               effectiveMfaElevationExpiresAt = grant.ExpiresAtUtc;
            }
         }
      }

      var permCtx = new PrincipalPermissionContext<TMask>(
         auth.SubjectId ?? string.Empty,
         auth.TenantId,
         granted,
         explicitDenyMask: combinedDenies,
         hasScopeAttenuation: hasScopes,
         scopeAttenuationMask: scopeMask,
         mfaVerifiedAtUtc: effectiveMfaVerifiedAt);

      var evalReq = permCtx.CreateRequest(
         requiredMask,
         mode,
         targetTenantId: targetTenantId,
         requireMfa: requireMfa,
         maxMfaAge: maxMfaAge,
         resource: resource ?? httpContext.Request.Path.Value,
         action: httpContext.Request.Method) with
      {
         MfaElevationExpiresAtUtc = effectiveMfaElevationExpiresAt
      };

      var decision = engine.Evaluate(in evalReq);

      if (!decision.IsAllowed)
      {
         return CreateForbiddenResult(httpContext, decision.DenyReason);
      }

      return await next(invocationContext).ConfigureAwait(false);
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

   private static IResult CreateForbiddenResult(HttpContext httpContext, PermissionDenyReason denyReason)
   {
      httpContext.Response.Headers.CacheControl = "no-store";
      httpContext.Response.Headers.XContentTypeOptions = "nosniff";
      var reasonName = denyReason.ToFastString();
      return Results.Text(
         $"{{\"error\":\"forbidden\",\"reason\":\"{reasonName}\"}}",
         "application/json; charset=utf-8",
         statusCode: StatusCodes.Status403Forbidden);
   }
}
