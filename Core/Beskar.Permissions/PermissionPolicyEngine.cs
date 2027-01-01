using System.Runtime.CompilerServices;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions;

/// <summary>
/// Zero-allocation O(1) bitmask authorization engine implementing explicit Deny precedence,
/// compile-time implication expansion, credential scope attenuation, tenant isolation, and step-up MFA checks.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public sealed class PermissionPolicyEngine<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   private static readonly TimeSpan MaxFutureMfaClockSkew = TimeSpan.FromMinutes(1);

   private readonly IPermissionCatalog<TMask> _catalog;
   private readonly TimeProvider _timeProvider;
   private readonly IPermissionAuditObserver _auditObserver;
   private readonly bool _hasAuditObserver;
   private readonly bool _auditAllowedChecks;

   /// <summary>Initializes a new <see cref="PermissionPolicyEngine{TMask}"/>.</summary>
   public PermissionPolicyEngine(
      IPermissionCatalog<TMask> catalog,
      TimeProvider? timeProvider = null,
      IPermissionAuditObserver? auditObserver = null,
      bool auditAllowedChecks = false)
   {
      ArgumentNullException.ThrowIfNull(catalog);

      _catalog = catalog;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _auditObserver = auditObserver ?? NullPermissionAuditObserver.Instance;
      _hasAuditObserver = !ReferenceEquals(_auditObserver, NullPermissionAuditObserver.Instance);
      _auditAllowedChecks = auditAllowedChecks;
   }

   /// <summary>Gets the underlying compile-time permission catalog.</summary>
   public IPermissionCatalog<TMask> Catalog => _catalog;

   /// <summary>Gets the clock used for time-sensitive policy evaluation.</summary>
   public TimeProvider TimeProvider => _timeProvider;

   /// <summary>Computes the effective permission mask after optional implication expansion, explicit denies, and scope attenuation.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public TMask ComputeEffectiveMask(
      TMask grantedMask,
      TMask explicitDenyMask = default,
      bool hasScopeAttenuation = false,
      TMask scopeAttenuationMask = default,
      bool expandImplications = true)
   {
      var unDeniedDirect = grantedMask.Except(explicitDenyMask);
      var expanded = expandImplications
         ? _catalog.ExpandImplications(unDeniedDirect)
         : unDeniedDirect;

      var afterDeny = expanded.Except(explicitDenyMask);

      if (!hasScopeAttenuation)
      {
         return afterDeny;
      }

      var effectiveScopeCeiling = expandImplications
         ? _catalog.ExpandImplications(scopeAttenuationMask)
         : scopeAttenuationMask;

      return afterDeny.Intersect(effectiveScopeCeiling);
   }

   /// <summary>Evaluates an authorization request in O(1) time with zero allocations on the un-audited fast path.</summary>
   public PermissionEvaluationResult<TMask> Evaluate(in PermissionEvaluationRequest<TMask> request)
   {
      var now = _timeProvider.GetUtcNow();
      var result = EvaluateCore(in request, now);

      if (_hasAuditObserver && (!result.IsAllowed || _auditAllowedChecks))
      {
         NotifyObserverShielded(in request, in result);
      }

      return result;
   }

   /// <summary>Evaluates a bitmask authorization request together with a contextual ABAC condition.</summary>
   public PermissionEvaluationResult<TMask> EvaluateWithCondition<TContext>(
      in PermissionEvaluationRequest<TMask> request,
      TContext context,
      IPermissionCondition<TMask, TContext> condition)
   {
      ArgumentNullException.ThrowIfNull(condition);

      var now = _timeProvider.GetUtcNow();
      var result = EvaluateCore(in request, now);

      if (result.IsAllowed)
      {
         bool satisfied;

         try
         {
            satisfied = condition.IsSatisfied(in request, result.EffectiveMask, context);
         }
         catch (Exception)
         {
            satisfied = false;
         }

         if (!satisfied)
         {
            result = result with
            {
               IsAllowed = false,
               DenyReason = PermissionDenyReason.ConditionFailed
            };
         }
      }

      if (_hasAuditObserver && (!result.IsAllowed || _auditAllowedChecks))
      {
         NotifyObserverShielded(in request, in result);
      }

      return result;
   }

   private PermissionEvaluationResult<TMask> EvaluateCore(in PermissionEvaluationRequest<TMask> request, DateTimeOffset now)
   {
      if (!request.IsAuthenticated)
      {
         return new(
            IsAllowed: false,
            DenyReason: PermissionDenyReason.Unauthenticated,
            EffectiveMask: TMask.Empty,
            MissingMask: request.RequiredMask,
            DeniedByExplicitDenyMask: TMask.Empty,
            AttenuatedByScopeMask: TMask.Empty,
            EvaluatedAtUtc: now);
      }

      if (!string.IsNullOrEmpty(request.TargetTenantId)
         && !string.Equals(request.TenantId, request.TargetTenantId, StringComparison.Ordinal))
      {
         return new(
            IsAllowed: false,
            DenyReason: PermissionDenyReason.TenantMismatch,
            EffectiveMask: TMask.Empty,
            MissingMask: request.RequiredMask,
            DeniedByExplicitDenyMask: TMask.Empty,
            AttenuatedByScopeMask: TMask.Empty,
            EvaluatedAtUtc: now);
      }

      var unDeniedDirect = request.GrantedMask.Except(request.ExplicitDenyMask);
      var expandedUnDenied = request.ExpandImplications
         ? _catalog.ExpandImplications(unDeniedDirect)
         : unDeniedDirect;

      var afterDeny = expandedUnDenied.Except(request.ExplicitDenyMask);

      var effectiveScopeCeiling = request.HasScopeAttenuation
         ? (request.ExpandImplications
            ? _catalog.ExpandImplications(request.ScopeAttenuationMask)
            : request.ScopeAttenuationMask)
         : TMask.Empty;

      var effective = request.HasScopeAttenuation
         ? afterDeny.Intersect(effectiveScopeCeiling)
         : afterDeny;

      if (request.RequireMfa || request.MaxMfaAge.HasValue)
      {
         if (!request.MfaVerifiedAtUtc.HasValue || request.MfaVerifiedAtUtc.Value == DateTimeOffset.MinValue)
         {
            return new(
               IsAllowed: false,
               DenyReason: PermissionDenyReason.MfaRequired,
               EffectiveMask: effective,
               MissingMask: TMask.Empty,
               DeniedByExplicitDenyMask: TMask.Empty,
               AttenuatedByScopeMask: TMask.Empty,
               EvaluatedAtUtc: now);
         }

         if (request.MfaVerifiedAtUtc.Value > now && request.MfaVerifiedAtUtc.Value - now > MaxFutureMfaClockSkew)
         {
            return new(
               IsAllowed: false,
               DenyReason: PermissionDenyReason.MfaExpired,
               EffectiveMask: effective,
               MissingMask: TMask.Empty,
               DeniedByExplicitDenyMask: TMask.Empty,
               AttenuatedByScopeMask: TMask.Empty,
               EvaluatedAtUtc: now);
         }

         if (request.MfaElevationExpiresAtUtc.HasValue
            && (request.MfaElevationExpiresAtUtc.Value <= now
               || request.MfaElevationExpiresAtUtc.Value <= request.MfaVerifiedAtUtc.Value))
         {
            return new(
               IsAllowed: false,
               DenyReason: PermissionDenyReason.MfaExpired,
               EffectiveMask: effective,
               MissingMask: TMask.Empty,
               DeniedByExplicitDenyMask: TMask.Empty,
               AttenuatedByScopeMask: TMask.Empty,
               EvaluatedAtUtc: now);
         }

         if (request.MaxMfaAge is { } maxMfaAge && (maxMfaAge < TimeSpan.Zero || now - request.MfaVerifiedAtUtc.Value > maxMfaAge))
         {
            return new(
               IsAllowed: false,
               DenyReason: PermissionDenyReason.MfaExpired,
               EffectiveMask: effective,
               MissingMask: TMask.Empty,
               DeniedByExplicitDenyMask: TMask.Empty,
               AttenuatedByScopeMask: TMask.Empty,
               EvaluatedAtUtc: now);
         }
      }

      switch (request.Mode)
      {
         case PermissionCheckMode.All:
         {
            if (request.RequiredMask.IsEmpty)
            {
               return new(
                  IsAllowed: false,
                  DenyReason: PermissionDenyReason.MissingPermissions,
                  EffectiveMask: effective,
                  MissingMask: TMask.Empty,
                  DeniedByExplicitDenyMask: TMask.Empty,
                  AttenuatedByScopeMask: TMask.Empty,
                  EvaluatedAtUtc: now);
            }

            var missing = request.RequiredMask.Except(effective);

            if (missing.IsEmpty)
            {
               return new(
                  IsAllowed: true,
                  DenyReason: PermissionDenyReason.None,
                  EffectiveMask: effective,
                  MissingMask: TMask.Empty,
                  DeniedByExplicitDenyMask: TMask.Empty,
                  AttenuatedByScopeMask: TMask.Empty,
                  EvaluatedAtUtc: now);
            }

            var blockedByDeny = TMask.Empty;

            if (!request.ExplicitDenyMask.IsEmpty)
            {
               var rawExpanded = request.ExpandImplications
                  ? _catalog.ExpandImplications(request.GrantedMask)
                  : request.GrantedMask;
               blockedByDeny = rawExpanded.Except(afterDeny).Intersect(missing);
            }

            var blockedByScope = request.HasScopeAttenuation
               ? afterDeny.Except(effectiveScopeCeiling).Intersect(missing)
               : TMask.Empty;

            var reason = !blockedByDeny.IsEmpty
               ? PermissionDenyReason.ExplicitlyDenied
               : !blockedByScope.IsEmpty
                  ? PermissionDenyReason.AttenuatedByScope
                  : PermissionDenyReason.MissingPermissions;

            return new(
               IsAllowed: false,
               DenyReason: reason,
               EffectiveMask: effective,
               MissingMask: missing,
               DeniedByExplicitDenyMask: blockedByDeny,
               AttenuatedByScopeMask: blockedByScope,
               EvaluatedAtUtc: now);
         }

         case PermissionCheckMode.Any:
         {
            if (request.RequiredMask.IsEmpty)
            {
               return new(
                  IsAllowed: false,
                  DenyReason: PermissionDenyReason.MissingPermissions,
                  EffectiveMask: effective,
                  MissingMask: TMask.Empty,
                  DeniedByExplicitDenyMask: TMask.Empty,
                  AttenuatedByScopeMask: TMask.Empty,
                  EvaluatedAtUtc: now);
            }

            if (effective.HasAny(request.RequiredMask))
            {
               return new(
                  IsAllowed: true,
                  DenyReason: PermissionDenyReason.None,
                  EffectiveMask: effective,
                  MissingMask: TMask.Empty,
                  DeniedByExplicitDenyMask: TMask.Empty,
                  AttenuatedByScopeMask: TMask.Empty,
                  EvaluatedAtUtc: now);
            }

            var blockedByDeny = TMask.Empty;

            if (!request.ExplicitDenyMask.IsEmpty)
            {
               var rawExpanded = request.ExpandImplications
                  ? _catalog.ExpandImplications(request.GrantedMask)
                  : request.GrantedMask;
               blockedByDeny = rawExpanded.Except(afterDeny).Intersect(request.RequiredMask);
            }

            var blockedByScope = request.HasScopeAttenuation
               ? afterDeny.Except(effectiveScopeCeiling).Intersect(request.RequiredMask)
               : TMask.Empty;

            var reason = !blockedByDeny.IsEmpty
               ? PermissionDenyReason.ExplicitlyDenied
               : !blockedByScope.IsEmpty
                  ? PermissionDenyReason.AttenuatedByScope
                  : PermissionDenyReason.MissingPermissions;

            return new(
               IsAllowed: false,
               DenyReason: reason,
               EffectiveMask: effective,
               MissingMask: request.RequiredMask,
               DeniedByExplicitDenyMask: blockedByDeny,
               AttenuatedByScopeMask: blockedByScope,
               EvaluatedAtUtc: now);
         }

         case PermissionCheckMode.None:
         {
            if (request.RequiredMask.IsEmpty)
            {
               return new(
                  IsAllowed: false,
                  DenyReason: PermissionDenyReason.MissingPermissions,
                  EffectiveMask: effective,
                  MissingMask: TMask.Empty,
                  DeniedByExplicitDenyMask: TMask.Empty,
                  AttenuatedByScopeMask: TMask.Empty,
                  EvaluatedAtUtc: now);
            }

            var forbiddenPresent = effective.Intersect(request.RequiredMask);

            if (forbiddenPresent.IsEmpty)
            {
               return new(
                  IsAllowed: true,
                  DenyReason: PermissionDenyReason.None,
                  EffectiveMask: effective,
                  MissingMask: TMask.Empty,
                  DeniedByExplicitDenyMask: TMask.Empty,
                  AttenuatedByScopeMask: TMask.Empty,
                  EvaluatedAtUtc: now);
            }

            return new(
               IsAllowed: false,
               DenyReason: PermissionDenyReason.ForbiddenPermissionPresent,
               EffectiveMask: effective,
               MissingMask: forbiddenPresent,
               DeniedByExplicitDenyMask: TMask.Empty,
               AttenuatedByScopeMask: TMask.Empty,
               EvaluatedAtUtc: now);
         }

         default:
            return new(
               IsAllowed: false,
               DenyReason: PermissionDenyReason.MissingPermissions,
               EffectiveMask: effective,
               MissingMask: request.RequiredMask,
               DeniedByExplicitDenyMask: TMask.Empty,
               AttenuatedByScopeMask: TMask.Empty,
               EvaluatedAtUtc: now);
      }
   }

   private void NotifyObserverShielded(in PermissionEvaluationRequest<TMask> request, in PermissionEvaluationResult<TMask> result)
   {
      try
      {
         var requiredScopes = _catalog.FormatScopes(request.RequiredMask);
         var missingScopes = _catalog.FormatScopes(result.MissingMask);

         var auditEvent = new PermissionAuditEvent(
            result.EvaluatedAtUtc,
            request.SubjectId,
            request.TenantId,
            request.Resource,
            request.Action,
            result.IsAllowed,
            result.DenyReason,
            requiredScopes,
            missingScopes);

         _auditObserver.OnEvaluated(in auditEvent);
      }
      catch
      {
         // ignored
      }
   }
}
