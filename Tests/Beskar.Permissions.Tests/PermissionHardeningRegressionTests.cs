using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionHardeningRegressionTests
{
   [Test]
   public async Task ScopeAttenuationPreservesImpliedPermissionsWhileStillEnforcingExplicitDeny()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var apiKeyCtx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "api-key-user",
         tenantId: "tenant-a",
         grantedMask: SmallAppPermissionMask.OrdersWrite,
         hasScopeAttenuation: true,
         scopeAttenuationMask: SmallAppPermissionMask.OrdersWrite);

      var readReq = apiKeyCtx.CreateRequest(SmallAppPermissionMask.OrdersRead);
      var readRes = engine.Evaluate(in readReq);
      await Assert.That(readRes.IsAllowed).IsTrue();

      var writeReq = apiKeyCtx.CreateRequest(SmallAppPermissionMask.OrdersWrite);
      var writeRes = engine.Evaluate(in writeReq);
      await Assert.That(writeRes.IsAllowed).IsTrue();

      var deleteReq = apiKeyCtx.CreateRequest(SmallAppPermissionMask.OrdersDelete);
      var deleteRes = engine.Evaluate(in deleteReq);
      await Assert.That(deleteRes.IsAllowed).IsFalse();
      await Assert.That(deleteRes.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);

      var deniedCtx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "api-key-user",
         tenantId: "tenant-a",
         grantedMask: SmallAppPermissionMask.OrdersWrite,
         explicitDenyMask: SmallAppPermissionMask.OrdersRead,
         hasScopeAttenuation: true,
         scopeAttenuationMask: SmallAppPermissionMask.OrdersWrite);

      var deniedReadReq = deniedCtx.CreateRequest(SmallAppPermissionMask.OrdersRead);
      var deniedReadRes = engine.Evaluate(in deniedReadReq);
      await Assert.That(deniedReadRes.IsAllowed).IsFalse();
      await Assert.That(deniedReadRes.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);

      var exactNoExpandCtx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "api-key-user",
         tenantId: "tenant-a",
         grantedMask: SmallAppPermissionMask.OrdersWrite,
         hasScopeAttenuation: true,
         scopeAttenuationMask: SmallAppPermissionMask.OrdersWrite,
         expandImplications: false);

      var noExpandReadReq = exactNoExpandCtx.CreateRequest(SmallAppPermissionMask.OrdersRead);
      await Assert.That(engine.Evaluate(in noExpandReadReq).IsAllowed).IsFalse();
   }

   [Test]
   public async Task CompactMaskRejectsNonMinimalTrailingZeroBytesAndInvalidBitIndicesThrow()
   {
      await Assert.That(PermissionMask128.TryParseCompact("m1.".AsSpan(), out var empty128)).IsTrue();
      await Assert.That(empty128.IsEmpty).IsTrue();
      await Assert.That(PermissionMask128.TryParseCompact("m1.AA".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask128.TryParseCompact("m1.AQAA".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask128.TryParseCompact("m1.AQ".AsSpan(), out var bit0)).IsTrue();
      await Assert.That(bit0).IsEqualTo(PermissionMask128.FromBit(0));

      await Assert.That(PermissionMask256.TryParseCompact("m2.".AsSpan(), out var empty256)).IsTrue();
      await Assert.That(empty256.IsEmpty).IsTrue();
      await Assert.That(PermissionMask256.TryParseCompact("m2.AA".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask256.TryParseCompact("m2.AQAA".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask256.TryParseCompact("m2.AQ".AsSpan(), out var bit0256)).IsTrue();
      await Assert.That(bit0256).IsEqualTo(PermissionMask256.FromBit(0));

      await Assert.That(() => PermissionMask128.Empty.WithBit(-1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PermissionMask128.Empty.WithBit(128)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PermissionMask128.Empty.WithoutBit(128)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PermissionMask256.Empty.WithBit(-1)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PermissionMask256.Empty.WithBit(256)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => PermissionMask256.Empty.WithoutBit(256)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task RoleStoreEnforcesCaseSensitiveTenantIsolationAndCaseInsensitiveRoleNames()
   {
      var store = new InMemoryRolePermissionStore<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance);
      store.SetRole("Viewer", SmallAppPermissionMask.All, tenantId: "Tenant-A");

      await Assert.That(store.TryGetRoleMask("viewer".AsSpan(), out var upperTenantMask, "Tenant-A")).IsTrue();
      await Assert.That(upperTenantMask).IsEqualTo(SmallAppPermissionMask.All);

      await Assert.That(store.TryGetRoleMask("Viewer".AsSpan(), out var lowerTenantMask, "tenant-a")).IsTrue();
      await Assert.That(lowerTenantMask).IsEqualTo(SmallAppPermissionMask.RoleViewer);

      await Assert.That(store.RemoveRole("VIEWER", "Tenant-A")).IsTrue();
      await Assert.That(store.TryGetRoleMask("Viewer".AsSpan(), out var afterRemoveMask, "Tenant-A")).IsTrue();
      await Assert.That(afterRemoveMask).IsEqualTo(SmallAppPermissionMask.RoleViewer);
   }

   [Test]
   public async Task PolicyEngineHandlesExtremeFutureAndMaxValueMfaTimestampsWithoutOverflow()
   {
      var nearMax = DateTimeOffset.MaxValue.AddSeconds(-10);
      var clock = new PermissionsTestClock(nearMax);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var validCtx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "u1",
         tenantId: "t1",
         grantedMask: SmallAppPermissionMask.OrdersRead,
         mfaVerifiedAtUtc: DateTimeOffset.MaxValue);

      var nearMaxReq = validCtx.CreateRequest(SmallAppPermissionMask.OrdersRead, requireMfa: true, maxMfaAge: TimeSpan.FromMinutes(5));
      var nearMaxRes = engine.Evaluate(in nearMaxReq);
      await Assert.That(nearMaxRes.IsAllowed).IsTrue();

      var futureClock = new PermissionsTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var futureEngine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, futureClock);

      var farFutureMfa = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "u1",
         tenantId: "t1",
         grantedMask: SmallAppPermissionMask.OrdersRead,
         mfaVerifiedAtUtc: futureClock.GetUtcNow().AddMinutes(5));

      var futureReq = farFutureMfa.CreateRequest(SmallAppPermissionMask.OrdersRead, requireMfa: true);
      var futureRes = futureEngine.Evaluate(in futureReq);
      await Assert.That(futureRes.IsAllowed).IsFalse();
      await Assert.That(futureRes.DenyReason).IsEqualTo(PermissionDenyReason.MfaExpired);
   }

   [Test]
   public async Task CrossRoleExplicitDeniesOverrideOtherRolesAndImplicationsAndCatalogLookupIsO1()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var catalog = SmallAppPermissionCatalog.Instance;
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(catalog, clock);
      var roleStore = new InMemoryRolePermissionStore<SmallAppPermissionMask>(catalog);

      await Assert.That(SmallAppPermissionMask.RoleAdminDenies).IsEqualTo(SmallAppPermissionMask.SecurityImpersonate);
      await Assert.That(catalog.TryGetRoleDenyMask("Admin".AsSpan(), out var catalogAdminDenies)).IsTrue();
      await Assert.That(catalogAdminDenies).IsEqualTo(SmallAppPermissionMask.SecurityImpersonate);

      roleStore.SetRole(
         "NoReadRestriction",
         SmallAppPermissionMask.OrdersWrite,
         tenantId: "tenant-a",
         explicitDenyMask: SmallAppPermissionMask.OrdersRead);

      roleStore.ResolveRolesWithDenies(["Admin", "NoReadRestriction"], out var granted, out var denies, tenantId: "tenant-a");
      await Assert.That(denies.HasAll(SmallAppPermissionMask.SecurityImpersonate | SmallAppPermission.OrdersRead)).IsTrue();

      var ctx = new PrincipalPermissionContext<SmallAppPermissionMask>(
         subjectId: "u-restricted",
         tenantId: "tenant-a",
         grantedMask: granted,
         explicitDenyMask: denies,
         expandImplications: true);

      var readReq = ctx.CreateRequest(SmallAppPermissionMask.OrdersRead);
      var readRes = engine.Evaluate(in readReq);
      await Assert.That(readRes.IsAllowed).IsFalse();
      await Assert.That(readRes.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);

      var writeReq = ctx.CreateRequest(SmallAppPermissionMask.OrdersWrite);
      await Assert.That(engine.Evaluate(in writeReq).IsAllowed).IsTrue();

      await Assert.That(catalog.TryGetDescriptor(0, out var desc0)).IsTrue();
      await Assert.That(desc0.ScopeName).IsEqualTo("orders:read");
      await Assert.That(catalog.TryGetDescriptor(127, out var desc127)).IsTrue();
      await Assert.That(desc127.ScopeName).IsEqualTo("security:impersonate");
      await Assert.That(catalog.TryGetDescriptor(99, out _)).IsFalse();
   }
}
