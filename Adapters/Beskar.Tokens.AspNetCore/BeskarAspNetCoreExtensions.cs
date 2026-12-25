using System.Globalization;
using System.Text;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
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
         Func<HttpContext, PermissionScope[]>? scopeResolver = null)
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
               scopeResolver));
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
         Func<HttpContext, PermissionScope[]>? scopeResolver = null)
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
               scopeResolver));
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
      Func<HttpContext, PermissionScope[]>? scopeResolver)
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
      var roleStore = httpContext.RequestServices.GetRequiredService<IRolePermissionStore<TMask>>();
      var membershipStore = httpContext.RequestServices.GetService<IPermissionMembershipStore>();
      var overrideStore = httpContext.RequestServices.GetService<ISubjectPermissionOverrideStore<TMask>>();
      var elevationStore = httpContext.RequestServices.GetService<IMfaElevationStore>();
      var catalog = engine.Catalog;

      var roles = auth.Roles ?? [];
      var scopes = auth.Scopes ?? [];
      var scopeHierarchy = scopeResolver?.Invoke(httpContext);

      if (scopeHierarchy is null || scopeHierarchy.Length == 0)
      {
         scopeHierarchy = [PermissionScope.Global];
      }

      var memberships = membershipStore is not null && !string.IsNullOrWhiteSpace(auth.SubjectId)
         ? await membershipStore.ResolveMembershipsAsync(auth.SubjectId, auth.TenantId, scopeHierarchy, httpContext.RequestAborted).ConfigureAwait(false)
         : ResolvedSubjectMemberships.Empty;

      roleStore.ResolveRolesWithDenies(roles, out var tokenRoleMask, out var tokenRoleDenies, auth.TenantId);
      roleStore.ResolveRolesWithDenies(memberships.RoleNames, out var memberRoleMask, out var memberRoleDenies, auth.TenantId);

      var overrides = overrideStore is not null && (!string.IsNullOrWhiteSpace(auth.SubjectId) || memberships.GroupIds.Length > 0)
         ? await overrideStore.ResolveOverridesAsync(
            auth.SubjectId ?? string.Empty,
            memberships.GroupIds,
            auth.TenantId,
            scopeHierarchy,
            httpContext.RequestAborted).ConfigureAwait(false)
         : PermissionOverrideResolution<TMask>.Empty;

      var scopeMask = TMask.Empty;
      var hasScopes = scopes.Length > 0;

      for (var i = 0; i < scopes.Length; i++)
      {
         if (catalog.TryParseScope(scopes[i].AsSpan(), out var parsed))
         {
            scopeMask = scopeMask.Union(parsed);
         }
      }

      var granted = tokenRoleMask.Union(memberRoleMask).Union(overrides.AdditionalGrants);
      var combinedDenies = tokenRoleDenies.Union(memberRoleDenies).Union(overrides.ExplicitDenies);
      var hasScopeAttenuation = hasScopes;
      var effectiveScopeMask = scopeMask;

      if (!string.IsNullOrEmpty(auth.PermissionMaskRaw))
      {
         if (TMask.TryParse(auth.PermissionMaskRaw.AsSpan(), CultureInfo.InvariantCulture, out var embeddedMask))
         {
            granted = granted.Union(embeddedMask);
         }
         else
         {
            granted = TMask.Empty;
            hasScopeAttenuation = true;
            effectiveScopeMask = TMask.Empty;
         }
      }
      else if (granted.IsEmpty && hasScopes)
      {
         granted = scopeMask;
      }

      var targetTenantId = targetTenantResolver?.Invoke(httpContext);
      var effectiveMfaVerifiedAt = auth.MfaVerifiedAtUtc;

      if ((requireMfa || maxMfaAge.HasValue)
         && elevationStore is not null
         && !string.IsNullOrWhiteSpace(auth.SubjectId))
      {
         var grant = await elevationStore.GetActiveElevationAsync(
            auth.SubjectId,
            auth.TenantId,
            auth.TokenId,
            scopeHierarchy,
            httpContext.RequestAborted).ConfigureAwait(false);

         if (grant is not null && (!effectiveMfaVerifiedAt.HasValue || grant.VerifiedAtUtc > effectiveMfaVerifiedAt.Value))
         {
            effectiveMfaVerifiedAt = grant.VerifiedAtUtc;
         }
      }

      var permCtx = new PrincipalPermissionContext<TMask>(
         auth.SubjectId ?? string.Empty,
         auth.TenantId,
         granted,
         explicitDenyMask: combinedDenies,
         hasScopeAttenuation: hasScopeAttenuation,
         scopeAttenuationMask: effectiveScopeMask,
         mfaVerifiedAtUtc: effectiveMfaVerifiedAt);

      var evalReq = permCtx.CreateRequest(
         requiredMask,
         mode,
         targetTenantId: targetTenantId,
         requireMfa: requireMfa,
         maxMfaAge: maxMfaAge,
         resource: resource ?? httpContext.Request.Path.Value,
         action: httpContext.Request.Method);

      var decision = engine.Evaluate(in evalReq);

      if (!decision.IsAllowed)
      {
         httpContext.Response.Headers.CacheControl = "no-store";
         httpContext.Response.Headers.XContentTypeOptions = "nosniff";
         var reasonName = decision.DenyReason.ToFastString();
         return Results.Text(
            $"{{\"error\":\"forbidden\",\"reason\":\"{reasonName}\"}}",
            "application/json; charset=utf-8",
            statusCode: StatusCodes.Status403Forbidden);
      }

      return await next(invocationContext).ConfigureAwait(false);
   }
}
