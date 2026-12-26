using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.DependencyInjection;
using Beskar.Permissions.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionPolicyAndEvaluatorComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments(PermissionCheckMode.All, true, false, false, true, PermissionDenyReason.None)]
   [Arguments(PermissionCheckMode.All, false, true, false, false, PermissionDenyReason.MissingPermissions)]
   [Arguments(PermissionCheckMode.All, true, false, true, false, PermissionDenyReason.ExplicitlyDenied)]
   [Arguments(PermissionCheckMode.Any, false, true, false, true, PermissionDenyReason.None)]
   [Arguments(PermissionCheckMode.Any, false, false, false, false, PermissionDenyReason.MissingPermissions)]
   [Arguments(PermissionCheckMode.None, false, false, false, true, PermissionDenyReason.None)]
   [Arguments(PermissionCheckMode.None, true, false, false, false, PermissionDenyReason.ForbiddenPermissionPresent)]
   public async Task PolicyEngineEvaluatesAllCheckModesWithGrantsAndExplicitDenies(
      PermissionCheckMode mode,
      bool grantWrite,
      bool grantRead,
      bool denyWrite,
      bool expectedAllowed,
      PermissionDenyReason expectedReason)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var granted = SmallAppPermissionMask.Empty;

      if (grantWrite)
      {
         granted |= SmallAppPermissionMask.OrdersWrite;
      }

      if (grantRead)
      {
         granted |= SmallAppPermissionMask.OrdersRead;
      }

      var denied = denyWrite ? SmallAppPermissionMask.OrdersWrite : SmallAppPermissionMask.Empty;
      var required = mode == PermissionCheckMode.None
         ? SmallAppPermissionMask.OrdersWrite
         : SmallAppPermissionMask.OrdersWrite | SmallAppPermissionMask.OrdersRead;

      var result = engine.Evaluate(new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         TenantId = "acme",
         GrantedMask = granted,
         ExplicitDenyMask = denied,
         RequiredMask = required,
         Mode = mode,
         ExpandImplications = true
      });

      await Assert.That(result.IsAllowed).IsEqualTo(expectedAllowed);
      await Assert.That(result.DenyReason).IsEqualTo(expectedReason);
   }

   [Test]
   [Arguments(0, 15, true, PermissionDenyReason.None)]
   [Arguments(14, 15, true, PermissionDenyReason.None)]
   [Arguments(15, 15, true, PermissionDenyReason.None)]
   [Arguments(16, 15, false, PermissionDenyReason.MfaExpired)]
   public async Task PolicyEngineEnforcesMfaAgeBoundariesExactly(
      int mfaAgeMinutes,
      int maxMfaAgeMinutes,
      bool expectedAllowed,
      PermissionDenyReason expectedReason)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var res = engine.Evaluate(new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         GrantedMask = SmallAppPermissionMask.OrdersDelete,
         RequiredMask = SmallAppPermissionMask.OrdersDelete,
         RequireMfa = true,
         MfaVerifiedAtUtc = BaseTime.AddMinutes(-mfaAgeMinutes),
         MaxMfaAge = TimeSpan.FromMinutes(maxMfaAgeMinutes)
      });

      await Assert.That(res.IsAllowed).IsEqualTo(expectedAllowed);
      await Assert.That(res.DenyReason).IsEqualTo(expectedReason);
   }

   [Test]
   [Arguments("acme", "acme", true, PermissionDenyReason.None)]
   [Arguments("acme", "ACME", false, PermissionDenyReason.TenantMismatch)]
   [Arguments("acme", "other", false, PermissionDenyReason.TenantMismatch)]
   [Arguments(null, "acme", false, PermissionDenyReason.TenantMismatch)]
   [Arguments("acme", null, true, PermissionDenyReason.None)]
   public async Task PolicyEngineEnforcesOrdinalCaseSensitiveTenantIsolation(
      string? callerTenant,
      string? targetTenant,
      bool expectedAllowed,
      PermissionDenyReason expectedReason)
   {
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(
         SmallAppPermissionCatalog.Instance,
         new PermissionsTestClock(BaseTime));

      var res = engine.Evaluate(new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         TenantId = callerTenant,
         TargetTenantId = targetTenant,
         GrantedMask = SmallAppPermissionMask.OrdersRead,
         RequiredMask = SmallAppPermissionMask.OrdersRead
      });

      await Assert.That(res.IsAllowed).IsEqualTo(expectedAllowed);
      await Assert.That(res.DenyReason).IsEqualTo(expectedReason);
   }

   [Test]
   public async Task PolicyEngineEvaluatesUnauthenticatedScopeAttenuationConditionsAndShieldsThrowingObserver()
   {
      var clock = new PermissionsTestClock(BaseTime);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(
         SmallAppPermissionCatalog.Instance,
         clock,
         auditObserver: new ThrowingPermissionAuditObserver(),
         auditAllowedChecks: true);

      var unauth = engine.Evaluate(new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = false,
         GrantedMask = SmallAppPermissionMask.All,
         RequiredMask = SmallAppPermissionMask.OrdersRead
      });
      await Assert.That(unauth.DenyReason).IsEqualTo(PermissionDenyReason.Unauthenticated);

      var attenuated = engine.Evaluate(new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         GrantedMask = SmallAppPermissionMask.OrdersDelete,
         RequiredMask = SmallAppPermissionMask.OrdersDelete,
         HasScopeAttenuation = true,
         ScopeAttenuationMask = SmallAppPermissionMask.OrdersRead
      });
      await Assert.That(attenuated.DenyReason).IsEqualTo(PermissionDenyReason.AttenuatedByScope);

      var ownerCondition = new OwnerMatchCondition();
      var req = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         GrantedMask = SmallAppPermissionMask.OrdersWrite,
         RequiredMask = SmallAppPermissionMask.OrdersWrite
      };

      var ownerOk = engine.EvaluateWithCondition(in req, "user:alice", ownerCondition);
      var ownerDenied = engine.EvaluateWithCondition(in req, "user:bob", ownerCondition);

      await Assert.That(ownerOk.IsAllowed).IsTrue();
      await Assert.That(ownerDenied.IsAllowed).IsFalse();
      await Assert.That(ownerDenied.DenyReason).IsEqualTo(PermissionDenyReason.ConditionFailed);
   }

   [Test]
   [Arguments(true, true)]
   [Arguments(false, false)]
   public async Task ScopedEvaluatorHonorsTreatTokenScopesAsGrantsAndDirectoryResolutionFlags(
      bool treatScopesAsGrants,
      bool expectedAllowed)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var roles = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roles, memberships, overrides);

      var decision = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "svc:scope-only",
         TenantId = "acme",
         TokenScopes = ["proj:read"],
         RequiredMask = DomainProjectPermissionMask.Read,
         TreatTokenScopesAsGrants = treatScopesAsGrants,
         ResolveSubjectDirectoryPermissions = false
      });

      await Assert.That(decision.IsAllowed).IsEqualTo(expectedAllowed);
   }

   [Test]
   public async Task ScopedEvaluatorComposesRolesGroupsOverridesDeniesAndMfaElevationAndDiWiresCleanly()
   {
      var clock = new PermissionsTestClock(BaseTime);
      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddBeskarPermissionSet<DomainProjectPermissionMask, DomainProjectPermissionCatalog>(auditAllowedChecks: false);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var memberships = provider.GetRequiredService<IPermissionMembershipStore>();
      var overrides = provider.GetRequiredService<ISubjectPermissionOverrideStore<DomainProjectPermissionMask>>();
      var elevations = provider.GetRequiredService<IMfaElevationStore>();
      var evaluator = provider.GetRequiredService<IScopedPermissionEvaluator<DomainProjectPermissionMask>>();

      await memberships.UpsertGroupAsync("g:dev", "Developers", "acme");
      await memberships.AssignRoleToGroupAsync("g:dev", "Maintainer", "acme", PermissionScope.Project("p1"));
      await memberships.AddMemberToGroupAsync("g:dev", "u1", "acme");
      await overrides.SetGroupOverrideAsync("g:dev", DomainProjectPermissionMask.Empty, DomainProjectPermissionMask.Secrets, "acme", PermissionScope.Project("p1"));

      var scopeChain = PermissionScope.Chain(PermissionScope.Project("p1"));

      var deployBeforeMfa = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         TenantId = "acme",
         SessionId = "s1",
         ScopeHierarchy = scopeChain,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true
      });
      await Assert.That(deployBeforeMfa.DenyReason).IsEqualTo(PermissionDenyReason.MfaRequired);

      await elevations.GrantElevationAsync("u1", TimeSpan.FromMinutes(20), "acme", "s1", PermissionScope.Project("p1"));

      var deployAfterMfa = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         TenantId = "acme",
         SessionId = "s1",
         ScopeHierarchy = scopeChain,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(30)
      });
      await Assert.That(deployAfterMfa.IsAllowed).IsTrue();

      var deniedSecrets = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         TenantId = "acme",
         SessionId = "s1",
         ScopeHierarchy = scopeChain,
         RequiredMask = DomainProjectPermissionMask.Secrets
      });
      await Assert.That(deniedSecrets.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
   }

   [Test]
   public async Task SharedRoleCatalogBindsAcrossMultipleDomainsAndNormalizesRoleNames()
   {
      var orgRoles = new InMemoryRolePermissionStore<DomainOrgPermissionMask>(DomainOrgPermissionCatalog.Instance);
      var projRoles = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);

      var catalog = new SharedRoleCatalog();
      catalog.ConfigureRole("  PlatformAdmin  ", role => role
         .On(orgRoles, DomainOrgPermissionMask.Audit | DomainOrgPermissionMask.List)
         .On(projRoles, DomainProjectPermissionMask.Read | DomainProjectPermissionMask.Deploy, explicitDenyMask: DomainProjectPermissionMask.Delete),
         tenantId: "acme");

      await Assert.That(catalog.ContainsRole("platformadmin")).IsTrue();
      await Assert.That(catalog.ContainsRole("PLATFORMADMIN")).IsTrue();
      await Assert.That(orgRoles.ResolveRoles(["platformadmin"], "acme").HasAll(DomainOrgPermissionMask.Audit)).IsTrue();

      projRoles.ResolveRolesWithDenies(["PLATFORMADMIN"], out var grants, out var denies, "acme");
      await Assert.That(grants.HasAll(DomainProjectPermissionMask.Deploy)).IsTrue();
      await Assert.That(denies.HasAll(DomainProjectPermissionMask.Delete)).IsTrue();
   }

   [Test]
   public async Task Enterprise512CatalogExpandsTransitiveImplicationsAcrossBoth256BitHalves()
   {
      var expanded = Enterprise512PermissionCatalog.Instance.ExpandImplications(Enterprise512PermissionMask.Lane7Max);

      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane7Max)).IsTrue();
      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane4Start)).IsTrue();
      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane3End)).IsTrue();
      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane0Start)).IsTrue();
      await Assert.That(expanded.Count).IsEqualTo(4);
   }
}
