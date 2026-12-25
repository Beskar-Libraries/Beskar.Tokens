using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.DependencyInjection;
using Beskar.Permissions.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionPolicyEngineTests
{
   [Test]
   public async Task ExplicitDenyPrecedenceScopeAttenuationTenantIsolationAndMfaStepUpAreEnforced()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);
      var roleStore = new InMemoryRolePermissionStore<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance);

      var anonReq = PrincipalPermissionContext<SmallAppPermissionMask>.Anonymous.CreateRequest(SmallAppPermissionMask.OrdersRead);
      var anonRes = engine.Evaluate(in anonReq);
      await Assert.That(anonRes.IsAllowed).IsFalse();
      await Assert.That(anonRes.DenyReason).IsEqualTo(PermissionDenyReason.Unauthenticated);

      var ctx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "user-1",
         tenantId: "tenant-a",
         grantedMask: roleStore.ResolveRoles(["Operator"], "tenant-a") | SmallAppPermission.OrdersDelete,
         explicitDenyMask: SmallAppPermissionMask.OrdersDelete,
         hasScopeAttenuation: true,
         scopeAttenuationMask: SmallAppPermissionMask.WildcardOrders,
         mfaVerifiedAtUtc: clock.GetUtcNow());

      var deniedByExplicit = ctx.CreateRequest(SmallAppPermissionMask.OrdersDelete, targetTenantId: "tenant-a");
      var denyRes = engine.Evaluate(in deniedByExplicit);
      await Assert.That(denyRes.IsAllowed).IsFalse();
      await Assert.That(denyRes.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
      await Assert.That(denyRes.DeniedByExplicitDenyMask).IsEqualTo(SmallAppPermissionMask.OrdersDelete);

      var attenuated = ctx.CreateRequest(SmallAppPermissionMask.WebhooksManage, targetTenantId: "tenant-a");
      var attRes = engine.Evaluate(in attenuated);
      await Assert.That(attRes.IsAllowed).IsFalse();
      await Assert.That(attRes.DenyReason).IsEqualTo(PermissionDenyReason.AttenuatedByScope);
      await Assert.That(attRes.AttenuatedByScopeMask).IsEqualTo(SmallAppPermissionMask.WebhooksManage);

      var tenantMismatch = ctx.CreateRequest(SmallAppPermissionMask.OrdersRead, targetTenantId: "tenant-b");
      var tenantRes = engine.Evaluate(in tenantMismatch);
      await Assert.That(tenantRes.IsAllowed).IsFalse();
      await Assert.That(tenantRes.DenyReason).IsEqualTo(PermissionDenyReason.TenantMismatch);

      var anyMode = ctx.CreateRequest(SmallAppPermissionMask.OrdersWrite | SmallAppPermission.SecurityImpersonate, mode: PermissionCheckMode.Any);
      await Assert.That(engine.Evaluate(in anyMode).IsAllowed).IsTrue();

      var noneMode = ctx.CreateRequest(SmallAppPermissionMask.OrdersRead, mode: PermissionCheckMode.None);
      var noneRes = engine.Evaluate(in noneMode);
      await Assert.That(noneRes.IsAllowed).IsFalse();
      await Assert.That(noneRes.DenyReason).IsEqualTo(PermissionDenyReason.ForbiddenPermissionPresent);

      var freshMfa = ctx.CreateRequest(SmallAppPermissionMask.OrdersWrite, requireMfa: true, maxMfaAge: TimeSpan.FromMinutes(10));
      await Assert.That(engine.Evaluate(in freshMfa).IsAllowed).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(11));
      var staleMfaRes = engine.Evaluate(in freshMfa);
      await Assert.That(staleMfaRes.IsAllowed).IsFalse();
      await Assert.That(staleMfaRes.DenyReason).IsEqualTo(PermissionDenyReason.MfaExpired);

      var condition = new OwnerMatchCondition();
      var okOwner = ctx.CreateRequest(SmallAppPermissionMask.OrdersWrite);
      await Assert.That(engine.EvaluateWithCondition(in okOwner, "user-1", condition).IsAllowed).IsTrue();
      var badOwner = engine.EvaluateWithCondition(in okOwner, "user-2", condition);
      await Assert.That(badOwner.IsAllowed).IsFalse();
      await Assert.That(badOwner.DenyReason).IsEqualTo(PermissionDenyReason.ConditionFailed);
   }

   [Test]
   public async Task RoleStoreSupportsTenantOverridesAndObserverFailuresAreShieldedAndDiPassesStrictValidation()
   {
      var throwingObserver = new ThrowingPermissionAuditObserver();
      var services = new ServiceCollection();
      services.AddSingleton<IPermissionAuditObserver>(throwingObserver);
      services.AddBeskarPermissionSet<SmallAppPermissionMask, SmallAppPermissionCatalog>(auditAllowedChecks: true);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var roleStore = provider.GetRequiredService<IRolePermissionStore<SmallAppPermissionMask>>();
      var engine = provider.GetRequiredService<PermissionPolicyEngine<SmallAppPermissionMask>>();

      var revBefore = roleStore.Revision;
      roleStore.SetRole("Viewer", SmallAppPermissionMask.WildcardOrders, tenantId: "tenant-vip");
      await Assert.That(roleStore.Revision).IsGreaterThan(revBefore);

      await Assert.That(roleStore.TryGetRoleMask("Viewer".AsSpan(), out var vipMask, "tenant-vip")).IsTrue();
      await Assert.That(vipMask).IsEqualTo(SmallAppPermissionMask.WildcardOrders);

      await Assert.That(roleStore.TryGetRoleMask("Viewer".AsSpan(), out var defaultMask, "tenant-standard")).IsTrue();
      await Assert.That(defaultMask).IsEqualTo(SmallAppPermissionMask.RoleViewer);

      var req = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         GrantedMask = vipMask,
         RequiredMask = SmallAppPermissionMask.OrdersWrite
      };

      var result = engine.Evaluate(in req);
      await Assert.That(result.IsAllowed).IsTrue();
      await Assert.That(throwingObserver.InvocationCount).IsEqualTo(1);
   }
}
