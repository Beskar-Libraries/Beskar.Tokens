using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCoreMembershipAndOverrideStoreTests
{
   [Test]
   public async Task NestedGroupsProjectLocalIsolationAndCyclePreventionPersistInSqlite()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await store.UpsertGroupAsync("team:eng", "Engineering", "acme", PermissionScope.Organization("acme"));
      await store.UpsertGroupAsync("team:backend", "Backend", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:eng");
      await store.UpsertGroupAsync("proj-a:release", "Apollo Release", "acme", PermissionScope.Project("proj-a"));

      await store.AssignRoleToGroupAsync("team:eng", "Contributor", "acme", PermissionScope.Project("proj-a"));
      await store.AssignRoleToGroupAsync("proj-a:release", "Maintainer", "acme", PermissionScope.Global);

      await store.AddMemberToGroupAsync("team:backend", "user:bob", "acme");
      await store.AddMemberToGroupAsync("proj-a:release", "user:bob", "acme");

      var onProjA = await store.ResolveMembershipsAsync(
         "user:bob",
         "acme",
         PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-a")));

      var onProjB = await store.ResolveMembershipsAsync(
         "user:bob",
         "acme",
         PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-b")));

      await Assert.That(onProjA.GroupIds.Contains("team:backend")).IsTrue();
      await Assert.That(onProjA.GroupIds.Contains("team:eng")).IsTrue();
      await Assert.That(onProjA.GroupIds.Contains("proj-a:release")).IsTrue();
      await Assert.That(onProjA.RoleNames.Contains("Contributor")).IsTrue();
      await Assert.That(onProjA.RoleNames.Contains("Maintainer")).IsTrue();

      await Assert.That(onProjB.GroupIds.Contains("proj-a:release")).IsFalse();
      await Assert.That(onProjB.RoleNames.Length).IsEqualTo(0);

      var cycleRejected = false;

      try
      {
         await store.UpsertGroupAsync("team:eng", "Engineering", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:backend");
      }
      catch (InvalidOperationException)
      {
         cycleRejected = true;
      }

      await Assert.That(cycleRejected).IsTrue();
   }

   [Test]
   public async Task DeletingGroupCleansUpMembersRoleAssignmentsAndChildParentsInSqlite()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await store.UpsertGroupAsync("team:parent", "Parent", "acme");
      await store.UpsertGroupAsync("team:child", "Child", "acme", parentGroupId: "team:parent");
      await store.AssignRoleToGroupAsync("team:parent", "Owner", "acme");
      await store.AddMemberToGroupAsync("team:parent", "user:alice", "acme");
      await store.AddMemberToGroupAsync("team:child", "user:bob", "acme");

      var deleted = await store.DeleteGroupAsync("team:parent", "acme");
      var childInfo = await store.GetGroupAsync("team:child", "acme");
      var aliceAfter = await store.ResolveMembershipsAsync("user:alice", "acme");
      var bobAfter = await store.ResolveMembershipsAsync("user:bob", "acme");

      await Assert.That(deleted).IsTrue();
      await Assert.That(childInfo).IsNotNull();
      await Assert.That(childInfo!.ParentGroupId).IsNull();
      await Assert.That(aliceAfter.GroupIds.Length).IsEqualTo(0);
      await Assert.That(aliceAfter.RoleNames.Length).IsEqualTo(0);
      await Assert.That(bobAfter.GroupIds.Contains("team:parent")).IsFalse();
      await Assert.That(bobAfter.RoleNames.Length).IsEqualTo(0);
   }

   [Test]
   public async Task TimedMembershipsRoleAssignmentsAndJitOverridesExpireAtExactTickBoundary()
   {
      var start = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);

      await memberships.UpsertGroupAsync("team:temp", "Temp", "acme");
      await memberships.AddMemberToGroupAsync("team:temp", "user:1", "acme", expiresAtUtc: start.AddMinutes(5));
      await memberships.AssignRoleToSubjectAsync("user:1", "Viewer", "acme", expiresAtUtc: start.AddMinutes(10));
      await overrides.SetSubjectOverrideAsync(
         "user:1",
         EfProjectPermissionMask.Deploy,
         tenantId: "acme",
         scope: PermissionScope.Project("proj-1"),
         expiresAtUtc: start.AddMinutes(5));

      PermissionScope[] proj1Scope = [PermissionScope.Project("proj-1")];

      clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
      var justBeforeMember = await memberships.ResolveMembershipsAsync("user:1", "acme", proj1Scope);
      var justBeforeOverride = await overrides.ResolveOverridesAsync("user:1", justBeforeMember.GroupIds, "acme", proj1Scope);

      await Assert.That(justBeforeMember.GroupIds.Contains("team:temp")).IsTrue();
      await Assert.That(justBeforeMember.RoleNames.Contains("Viewer")).IsTrue();
      await Assert.That(justBeforeOverride.AdditionalGrants.HasAll(EfProjectPermissionMask.Deploy)).IsTrue();

      clock.Advance(TimeSpan.FromTicks(1));
      var atBoundaryMember = await memberships.ResolveMembershipsAsync("user:1", "acme", proj1Scope);
      var atBoundaryOverride = await overrides.ResolveOverridesAsync("user:1", atBoundaryMember.GroupIds, "acme", proj1Scope);

      await Assert.That(atBoundaryMember.GroupIds.Contains("team:temp")).IsFalse();
      await Assert.That(atBoundaryMember.RoleNames.Contains("Viewer")).IsTrue();
      await Assert.That(atBoundaryOverride.AdditionalGrants.IsEmpty).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(5));
      var afterRoleExpiry = await memberships.ResolveMembershipsAsync("user:1", "acme", proj1Scope);
      await Assert.That(afterRoleExpiry.RoleNames.Length).IsEqualTo(0);
   }

   [Test]
   public async Task SubjectAndGroupOverridesWithExplicitDeniesPersistAcross512BitAndModularSets()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var projectOverrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var scaleOverrides = new EfCoreSubjectPermissionOverrideStore<EfScale512PermissionMask, BeskarPermissionsDbContext>(db.Factory, "Scale512", clock);

      await projectOverrides.SetGroupOverrideAsync(
         "group:contractors",
         EfProjectPermissionMask.Empty,
         explicitDenies: EfProjectPermissionMask.Deploy,
         tenantId: "acme",
         scope: PermissionScope.Global);

      await projectOverrides.SetSubjectOverrideAsync(
         "user:carol",
         EfProjectPermissionMask.Deploy | EfProjectPermissionMask.Secrets,
         tenantId: "acme",
         scope: PermissionScope.Project("proj-a"));

      await scaleOverrides.SetSubjectOverrideAsync(
         "user:carol",
         EfScale512PermissionMask.HighEnd | EfScale512PermissionMask.Low,
         explicitDenies: EfScale512PermissionMask.Mid,
         tenantId: "acme",
         scope: PermissionScope.Global);

      string[] groups = ["group:contractors"];
      PermissionScope[] projAScope = [PermissionScope.Project("proj-a")];

      var projRes = await projectOverrides.ResolveOverridesAsync("user:carol", groups, "acme", projAScope);
      var scaleRes = await scaleOverrides.ResolveOverridesAsync("user:carol", groups, "acme", projAScope);

      await Assert.That(projRes.AdditionalGrants.HasAll(EfProjectPermissionMask.Deploy | EfProjectPermissionMask.Secrets)).IsTrue();
      await Assert.That(projRes.ExplicitDenies.HasAll(EfProjectPermissionMask.Deploy)).IsTrue();
      await Assert.That(scaleRes.AdditionalGrants.HasAll(EfScale512PermissionMask.HighEnd | EfScale512PermissionMask.Low)).IsTrue();
      await Assert.That(scaleRes.ExplicitDenies.HasAll(EfScale512PermissionMask.Mid)).IsTrue();
   }

   [Test]
   public async Task CorruptedPersistedOverrideMaskFailsClosedWithInvalidOperationException()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      await using (var ctx = db.CreateDbContext())
      {
         ctx.PermissionOverrides.Add(new PermissionOverrideEntity
         {
            KeyHash = PermissionEntityKeyHash.ForOverride("Project", "acme", (byte)PermissionPrincipalKind.Subject, "user:x", string.Empty),
            PermissionSet = "Project",
            TenantId = "acme",
            PrincipalKind = (byte)PermissionPrincipalKind.Subject,
            PrincipalId = "user:x",
            ScopeKey = string.Empty,
            AllowMaskCompact = "m1.AQ",
            DenyMaskCompact = "BROKEN_MASK",
            UpdatedAtUtcTicks = 1
         });
         await ctx.SaveChangesAsync();
      }

      var store = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project");
      var threw = false;

      try
      {
         _ = await store.ResolveOverridesAsync("user:x", ReadOnlyMemory<string>.Empty, "acme");
      }
      catch (InvalidOperationException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task CaseSensitiveTenantIsolationHoldsAcrossGroupsMembershipsAndOverridesInSqlite()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);

      await memberships.UpsertGroupAsync("team:sec", "Security", "Acme");
      await memberships.AssignRoleToGroupAsync("team:sec", "Owner", "Acme");
      await memberships.AddMemberToGroupAsync("team:sec", "user:1", "Acme");
      await overrides.SetSubjectOverrideAsync("user:1", EfProjectPermissionMask.Delete, tenantId: "Acme");

      var upperMembers = await memberships.ResolveMembershipsAsync("user:1", "Acme");
      var lowerMembers = await memberships.ResolveMembershipsAsync("user:1", "acme");
      var lowerOverrides = await overrides.ResolveOverridesAsync("user:1", ReadOnlyMemory<string>.Empty, "acme");

      await Assert.That(upperMembers.RoleNames.Contains("Owner")).IsTrue();
      await Assert.That(lowerMembers.GroupIds.Length).IsEqualTo(0);
      await Assert.That(lowerMembers.RoleNames.Length).IsEqualTo(0);
      await Assert.That(lowerOverrides.AdditionalGrants.IsEmpty).IsTrue();
   }
}
