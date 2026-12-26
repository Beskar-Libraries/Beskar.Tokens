using System.Globalization;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCoreStoresComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments("   ")]
   [Arguments("bad\ntenant")]
   [Arguments("bad\ttenant")]
   [Arguments("bad\0tenant")]
   public async Task AllFourEfCoreStoresRejectInvalidTenantIdentifiers(string badTenant)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var roles = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);
      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      var roleSyncThrew = false;
      var roleAsyncThrew = false;
      var roleRemoveThrew = false;
      var groupThrew = false;
      var memberThrew = false;
      var assignThrew = false;
      var overrideThrew = false;
      var mfaGrantThrew = false;
      var mfaGetThrew = false;
      var mfaRevokeThrew = false;

      try { roles.SetRole("R1", EfProjectPermissionMask.Read, badTenant); } catch (ArgumentException) { roleSyncThrew = true; }
      try { await roles.SetRoleAsync("R1", EfProjectPermissionMask.Read, badTenant); } catch (ArgumentException) { roleAsyncThrew = true; }
      try { _ = await roles.RemoveRoleAsync("R1", badTenant); } catch (ArgumentException) { roleRemoveThrew = true; }
      try { await memberships.UpsertGroupAsync("g1", "G1", badTenant); } catch (ArgumentException) { groupThrew = true; }
      try { await memberships.AddMemberToGroupAsync("g1", "u1", badTenant); } catch (ArgumentException) { memberThrew = true; }
      try { await memberships.AssignRoleToSubjectAsync("u1", "Viewer", badTenant); } catch (ArgumentException) { assignThrew = true; }
      try { await overrides.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Read, tenantId: badTenant); } catch (ArgumentException) { overrideThrew = true; }
      try { await elevations.GrantElevationAsync("u1", TimeSpan.FromMinutes(5), tenantId: badTenant); } catch (ArgumentException) { mfaGrantThrew = true; }
      try { _ = await elevations.GetActiveElevationAsync("u1", tenantId: badTenant); } catch (ArgumentException) { mfaGetThrew = true; }
      try { _ = await elevations.RevokeElevationAsync("u1", tenantId: badTenant); } catch (ArgumentException) { mfaRevokeThrew = true; }

      await Assert.That(roleSyncThrew).IsTrue();
      await Assert.That(roleAsyncThrew).IsTrue();
      await Assert.That(roleRemoveThrew).IsTrue();
      await Assert.That(groupThrew).IsTrue();
      await Assert.That(memberThrew).IsTrue();
      await Assert.That(assignThrew).IsTrue();
      await Assert.That(overrideThrew).IsTrue();
      await Assert.That(mfaGrantThrew).IsTrue();
      await Assert.That(mfaGetThrew).IsTrue();
      await Assert.That(mfaRevokeThrew).IsTrue();
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   [Arguments("bad\nname")]
   [Arguments("bad\0name")]
   public async Task EfCoreRoleStoreRejectsInvalidRoleNamesOnSyncAndAsyncWrites(string badRoleName)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var roles = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);

      var syncThrew = false;
      var asyncThrew = false;

      try { roles.SetRole(badRoleName, EfProjectPermissionMask.Read, "acme"); } catch (ArgumentException) { syncThrew = true; }
      try { await roles.SetRoleAsync(badRoleName, EfProjectPermissionMask.Read, "acme"); } catch (ArgumentException) { asyncThrew = true; }

      await Assert.That(syncThrew).IsTrue();
      await Assert.That(asyncThrew).IsTrue();
   }

   [Test]
   [Arguments("CustomRole", "customrole")]
   [Arguments("  MixedCase  ", "MIXEDCASE")]
   [Arguments("Deploy_Ops", "deploy_ops")]
   [Arguments("Admin-EU", "admin-eu")]
   public async Task EfCoreRoleStoreSyncAndAsyncCrudNormalizeRoleNamesCaseInsensitively(string storedName, string queryName)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);

      store.SetRole(storedName, EfProjectPermissionMask.Deploy, "acme", explicitDenyMask: EfProjectPermissionMask.Delete);

      await Assert.That(store.TryGetRoleMask(queryName.AsSpan(), out var mask, "acme")).IsTrue();
      await Assert.That(store.TryGetRoleDenyMask(queryName.AsSpan(), out var deny, "acme")).IsTrue();
      await Assert.That(mask.HasAll(EfProjectPermissionMask.Deploy)).IsTrue();
      await Assert.That(deny.HasAll(EfProjectPermissionMask.Delete)).IsTrue();

      var cold = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);
      await Assert.That(cold.TryGetRoleMask(queryName.AsSpan(), out var coldMask, "acme")).IsTrue();
      await Assert.That(coldMask).IsEqualTo(mask);

      var removed = store.RemoveRole(queryName, "acme");
      await Assert.That(removed).IsTrue();
      await Assert.That(store.RemoveRole(queryName, "acme")).IsFalse();

      await cold.RefreshAsync();
      await Assert.That(cold.TryGetRoleMask(queryName.AsSpan(), out _, "acme")).IsFalse();
   }

   [Test]
   [Arguments("g1", "bad\ndisplay")]
   [Arguments("bad\ngroup", "Valid")]
   [Arguments("", "Valid")]
   [Arguments("g1", "")]
   [Arguments("g1", "   ")]
   public async Task EfCoreMembershipStoreRejectsInvalidGroupIdsAndDisplayNames(string groupId, string displayName)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      var threw = false;

      try
      {
         await store.UpsertGroupAsync(groupId, displayName, "acme");
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(0)]
   [Arguments(-1)]
   [Arguments(-60)]
   public async Task EfCoreMembershipAndOverrideStoresRejectNonFutureExpiries(int offsetSeconds)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var badExp = BaseTime.AddSeconds(offsetSeconds);

      var memberThrew = false;
      var subjRoleThrew = false;
      var groupRoleThrew = false;
      var overrideThrew = false;

      try { await memberships.AddMemberToGroupAsync("g1", "u1", "acme", badExp); } catch (ArgumentOutOfRangeException) { memberThrew = true; }
      try { await memberships.AssignRoleToSubjectAsync("u1", "Viewer", "acme", expiresAtUtc: badExp); } catch (ArgumentOutOfRangeException) { subjRoleThrew = true; }
      try { await memberships.AssignRoleToGroupAsync("g1", "Viewer", "acme", expiresAtUtc: badExp); } catch (ArgumentOutOfRangeException) { groupRoleThrew = true; }
      try { await overrides.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Read, tenantId: "acme", expiresAtUtc: badExp); } catch (ArgumentOutOfRangeException) { overrideThrew = true; }

      await Assert.That(memberThrew).IsTrue();
      await Assert.That(subjRoleThrew).IsTrue();
      await Assert.That(groupRoleThrew).IsTrue();
      await Assert.That(overrideThrew).IsTrue();
   }

   [Test]
   public async Task EfCoreMembershipStoreCrudListScopeFilterRoleRevocationAndSelfParentRejectionWork()
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      var selfParentThrew = false;

      try
      {
         await store.UpsertGroupAsync("g:self", "Self", "acme", parentGroupId: "g:self");
      }
      catch (InvalidOperationException)
      {
         selfParentThrew = true;
      }

      await Assert.That(selfParentThrew).IsTrue();

      await store.UpsertGroupAsync("g:root", "Root", "acme", PermissionScope.Organization("acme"));
      await store.UpsertGroupAsync("g:proj", "Proj", "acme", PermissionScope.Project("p1"), parentGroupId: "g:root");
      await store.UpsertGroupAsync("g:proj", "Proj Renamed", "acme", PermissionScope.Project("p1"), parentGroupId: "g:root");

      var fetched = await store.GetGroupAsync("g:proj", "acme");
      await Assert.That(fetched).IsNotNull();
      await Assert.That(fetched!.DisplayName).IsEqualTo("Proj Renamed");
      await Assert.That(fetched.ParentGroupId).IsEqualTo("g:root");

      var all = await store.ListGroupsAsync("acme");
      var scoped = await store.ListGroupsAsync("acme", PermissionScope.Project("p1"));
      await Assert.That(all.Count).IsEqualTo(2);
      await Assert.That(scoped.Count).IsEqualTo(1);

      await store.AddMemberToGroupAsync("g:proj", "u1", "acme", BaseTime.AddMinutes(5));
      await store.AddMemberToGroupAsync("g:proj", "u2", "acme");
      await Assert.That((await store.ListGroupMembersAsync("g:proj", "acme")).Count).IsEqualTo(2);

      clock.Advance(TimeSpan.FromMinutes(5));
      var activeMembers = await store.ListGroupMembersAsync("g:proj", "acme");
      await Assert.That(activeMembers.Count).IsEqualTo(1);
      await Assert.That(activeMembers[0]).IsEqualTo("u2");

      await Assert.That(await store.RemoveMemberFromGroupAsync("g:proj", "u2", "acme")).IsTrue();
      await Assert.That(await store.RemoveMemberFromGroupAsync("g:proj", "u2", "acme")).IsFalse();

      await store.AssignRoleToSubjectAsync("u1", "Maintainer", "acme", PermissionScope.Project("p1"));
      await store.AssignRoleToGroupAsync("g:root", "Viewer", "acme", PermissionScope.Global);
      await Assert.That(await store.RevokeRoleFromSubjectAsync("u1", "MAINTAINER", "acme", PermissionScope.Project("p1"))).IsTrue();
      await Assert.That(await store.RevokeRoleFromSubjectAsync("u1", "MAINTAINER", "acme", PermissionScope.Project("p1"))).IsFalse();
      await Assert.That(await store.RevokeRoleFromGroupAsync("g:root", "viewer", "acme", PermissionScope.Global)).IsTrue();
      await Assert.That(await store.RevokeRoleFromGroupAsync("g:root", "viewer", "acme", PermissionScope.Global)).IsFalse();
   }

   [Test]
   [Arguments(1)]
   [Arguments(15)]
   [Arguments(31)]
   public async Task EfCoreMembershipStoreAllowsValidChainDepthUpTo31Edges(int edgeCount)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await store.UpsertGroupAsync("n:0", "Node 0", "acme");

      for (var i = 1; i <= edgeCount; i++)
      {
         await store.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"n:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"Node {i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"n:{i - 1}"));
      }

      await store.AddMemberToGroupAsync(string.Create(CultureInfo.InvariantCulture, $"n:{edgeCount}"), "user:leaf", "acme");
      var resolved = await store.ResolveMembershipsAsync("user:leaf", "acme");

      await Assert.That(resolved.GroupIds.Length).IsEqualTo(edgeCount + 1);
      await Assert.That(resolved.GroupIds.Contains("n:0")).IsTrue();
   }

   [Test]
   public async Task EfCoreMembershipStoreRejectsDepth32EdgesAndMultiHopCycles()
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await store.UpsertGroupAsync("n:0", "Node 0", "acme");

      for (var i = 1; i <= 31; i++)
      {
         await store.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"n:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"Node {i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"n:{i - 1}"));
      }

      var depth32Threw = false;

      try
      {
         await store.UpsertGroupAsync("n:32", "Node 32", "acme", parentGroupId: "n:31");
      }
      catch (InvalidOperationException)
      {
         depth32Threw = true;
      }

      await Assert.That(depth32Threw).IsTrue();

      var multiHopCycleThrew = false;

      try
      {
         await store.UpsertGroupAsync("n:0", "Node 0", "acme", parentGroupId: "n:5");
      }
      catch (InvalidOperationException)
      {
         multiHopCycleThrew = true;
      }

      await Assert.That(multiHopCycleThrew).IsTrue();
   }

   [Test]
   [Arguments("bad\nreason")]
   [Arguments("bad\treason")]
   [Arguments("bad\0reason")]
   public async Task EfCoreOverrideStoreRejectsControlCharsInReasonAndClearsOnEmptyMasks(string badReason)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);

      var threw = false;

      try
      {
         await store.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Deploy, tenantId: "acme", reason: badReason);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();

      var rev0 = store.Revision;
      await store.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Deploy, EfProjectPermissionMask.Delete, "acme", PermissionScope.Project("p1"), reason: "JIT ticket #42");
      await Assert.That(store.Revision).IsGreaterThan(rev0);

      await store.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Empty, EfProjectPermissionMask.Empty, "acme", PermissionScope.Project("p1"));
      var afterClear = await store.ResolveOverridesAsync("u1", ReadOnlyMemory<string>.Empty, "acme", PermissionScope.Chain(PermissionScope.Project("p1")));
      await Assert.That(afterClear.AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(afterClear.ExplicitDenies.IsEmpty).IsTrue();

      await Assert.That(await store.RemoveSubjectOverrideAsync("u1", "acme", PermissionScope.Project("p1"))).IsFalse();
      await Assert.That(await store.RemoveGroupOverrideAsync("g1", "acme", PermissionScope.Global)).IsFalse();
   }

   [Test]
   [Arguments(0)]
   [Arguments(-1)]
   [Arguments(-300)]
   public async Task EfCoreMfaElevationStoreRejectsNonPositiveDurationAndInvalidBatchSizes(int badValue)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      var durationThrew = false;
      var batchThrew = false;

      try { await store.GrantElevationAsync("u1", TimeSpan.FromSeconds(badValue), "acme", "s1"); } catch (ArgumentOutOfRangeException) { durationThrew = true; }
      try { _ = await store.PruneExpiredAsync(badValue); } catch (ArgumentOutOfRangeException) { batchThrew = true; }

      await Assert.That(durationThrew).IsTrue();
      await Assert.That(batchThrew).IsTrue();
   }

   [Test]
   [Arguments("totp", "s1", true)]
   [Arguments("webauthn", null, true)]
   [Arguments("recovery", "s1", false)]
   public async Task EfCoreMfaElevationStoreHandlesSessionAgnosticVsSessionScopedAndSelectiveRevocation(
      string method,
      string? sessionId,
      bool revokeBySessionOnly)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(15), "acme", sessionId, PermissionScope.Organization("acme"), method);

      var forSession1 = await store.GetActiveElevationAsync("u1", "acme", "s1", PermissionScope.Chain(PermissionScope.Organization("acme")));
      var forSession2 = await store.GetActiveElevationAsync("u1", "acme", "s2", PermissionScope.Chain(PermissionScope.Organization("acme")));

      await Assert.That(forSession1).IsNotNull();
      await Assert.That(forSession1!.Method).IsEqualTo(method);
      await Assert.That(forSession2 is not null).IsEqualTo(sessionId is null);

      if (revokeBySessionOnly && sessionId is not null)
      {
         await Assert.That(await store.RevokeElevationAsync("u1", "acme", "s2")).IsFalse();
         await Assert.That(await store.RevokeElevationAsync("u1", "acme", sessionId)).IsTrue();
      }
      else
      {
         await Assert.That(await store.RevokeElevationAsync("u1", "acme")).IsTrue();
      }

      await Assert.That(await store.GetActiveElevationAsync("u1", "acme", "s1", PermissionScope.Chain(PermissionScope.Organization("acme")))).IsNull();
   }

   [Test]
   [Arguments("bad\nmethod")]
   [Arguments("bad\0method")]
   public async Task EfCoreMfaElevationStoreRejectsControlCharsAndOversizedMethodNames(string badMethod)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      var ctrlThrew = false;
      var lenThrew = false;

      try { await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(5), "acme", "s1", method: badMethod); } catch (ArgumentException) { ctrlThrew = true; }
      try { await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(5), "acme", "s1", method: new string('m', 65)); } catch (ArgumentException) { lenThrew = true; }

      await Assert.That(ctrlThrew).IsTrue();
      await Assert.That(lenThrew).IsTrue();
   }

   [Test]
   [Arguments(1)]
   [Arguments(3)]
   [Arguments(7)]
   [Arguments(50)]
   public async Task EfCoreMfaElevationStorePruneExpiredDeletesExactCountAcrossBatchSizes(int batchSize)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      for (var i = 0; i < 11; i++)
      {
         await store.GrantElevationAsync(
            string.Create(CultureInfo.InvariantCulture, $"u:{i}"),
            TimeSpan.FromMinutes(5),
            "acme",
            string.Create(CultureInfo.InvariantCulture, $"s:{i}"));
      }

      await store.GrantElevationAsync("u:keep", TimeSpan.FromHours(1), "acme", "s:keep");

      clock.Advance(TimeSpan.FromMinutes(5));
      var pruned = await store.PruneExpiredAsync(batchSize);

      await Assert.That(pruned).IsEqualTo(11);
      await Assert.That(await store.PruneExpiredAsync(batchSize)).IsEqualTo(0);
      await Assert.That(await store.GetActiveElevationAsync("u:keep", "acme", "s:keep")).IsNotNull();
   }
}
