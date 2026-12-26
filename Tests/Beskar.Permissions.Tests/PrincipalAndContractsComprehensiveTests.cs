using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PrincipalAndContractsComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments(PermissionDenyReason.None)]
   [Arguments(PermissionDenyReason.Unauthenticated)]
   [Arguments(PermissionDenyReason.MissingPermissions)]
   [Arguments(PermissionDenyReason.ExplicitlyDenied)]
   [Arguments(PermissionDenyReason.AttenuatedByScope)]
   [Arguments(PermissionDenyReason.TenantMismatch)]
   [Arguments(PermissionDenyReason.MfaRequired)]
   [Arguments(PermissionDenyReason.MfaExpired)]
   [Arguments(PermissionDenyReason.ConditionFailed)]
   [Arguments(PermissionDenyReason.ForbiddenPermissionPresent)]
   public async Task PermissionDenyReasonFastEnumMatchesToString(PermissionDenyReason reason)
   {
      await Assert.That(reason.ToFastString()).IsEqualTo(reason.ToString());
   }

   [Test]
   [Arguments(PermissionMaskWidth.Auto)]
   [Arguments(PermissionMaskWidth.Bits128)]
   [Arguments(PermissionMaskWidth.Bits256)]
   [Arguments(PermissionMaskWidth.Bits512)]
   public async Task PermissionMaskWidthFastEnumMatchesToString(PermissionMaskWidth width)
   {
      await Assert.That(width.ToFastString()).IsEqualTo(width.ToString());
   }

   [Test]
   [Arguments(PermissionPolicyEffect.Allow)]
   [Arguments(PermissionPolicyEffect.Deny)]
   public async Task PermissionPolicyEffectFastEnumMatchesToString(PermissionPolicyEffect effect)
   {
      await Assert.That(effect.ToFastString()).IsEqualTo(effect.ToString());
   }

   [Test]
   [Arguments(PermissionPrincipalKind.Subject)]
   [Arguments(PermissionPrincipalKind.Group)]
   public async Task PermissionPrincipalKindFastEnumMatchesToString(PermissionPrincipalKind kind)
   {
      await Assert.That(kind.ToFastString()).IsEqualTo(kind.ToString());
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   public async Task PrincipalPermissionContextRejectsBlankSubjectId(string badSubject)
   {
      var threw = false;

      try
      {
         _ = new PrincipalPermissionContext<SmallAppPermissionMask>(badSubject, "acme", SmallAppPermissionMask.OrdersRead);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(PermissionCheckMode.All, true, false, true)]
   [Arguments(PermissionCheckMode.All, false, false, false)]
   [Arguments(PermissionCheckMode.Any, true, false, true)]
   [Arguments(PermissionCheckMode.None, true, false, false)]
   [Arguments(PermissionCheckMode.All, true, true, false)]
   public async Task PrincipalPermissionContextCreateRequestIntegratesWithPolicyEngine(
      PermissionCheckMode mode,
      bool grantDelete,
      bool attenuateToReadOnly,
      bool expectedAllowed)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);
      var ctx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "user:ctx",
         tenantId: "acme",
         grantedMask: grantDelete ? SmallAppPermissionMask.OrdersDelete : SmallAppPermissionMask.OrdersRead,
         hasScopeAttenuation: attenuateToReadOnly,
         scopeAttenuationMask: attenuateToReadOnly ? SmallAppPermissionMask.OrdersRead : SmallAppPermissionMask.Empty,
         mfaVerifiedAtUtc: BaseTime);

      var req = ctx.CreateRequest(
         requiredMask: SmallAppPermissionMask.OrdersDelete,
         mode: mode,
         targetTenantId: "acme",
         requireMfa: true,
         maxMfaAge: TimeSpan.FromMinutes(10),
         resource: "/orders/1",
         action: "DELETE");

      var result = engine.Evaluate(in req);

      await Assert.That(result.IsAllowed).IsEqualTo(expectedAllowed);
      await Assert.That(PrincipalPermissionContext<SmallAppPermissionMask>.Anonymous.IsAuthenticated).IsFalse();
   }

   [Test]
   public async Task ContractModelsAndNullObserverMaintainCleanEmptyDefaults()
   {
      await Assert.That(PermissionOverrideResolution<SmallAppPermissionMask>.Empty.AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(PermissionOverrideResolution<SmallAppPermissionMask>.Empty.ExplicitDenies.IsEmpty).IsTrue();
      await Assert.That(ResolvedSubjectMemberships.Empty.GroupIds.Length).IsEqualTo(0);
      await Assert.That(ResolvedSubjectMemberships.Empty.RoleNames.Length).IsEqualTo(0);

      var grant = new MfaElevationGrant("u1", "acme", "s1", PermissionScope.Project("p1"), BaseTime, BaseTime.AddMinutes(10), "totp");
      await Assert.That(grant.SubjectId).IsEqualTo("u1");
      await Assert.That(grant.TenantId).IsEqualTo("acme");
      await Assert.That(grant.SessionId).IsEqualTo("s1");
      await Assert.That(grant.Method).IsEqualTo("totp");

      var auditEvt = new PermissionAuditEvent(BaseTime, "u1", "acme", "res", "GET", true, PermissionDenyReason.None, "orders:read", string.Empty);
      NullPermissionAuditObserver.Instance.OnEvaluated(in auditEvt);
   }
}
