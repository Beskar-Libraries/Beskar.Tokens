using System.Globalization;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class InMemoryPermissionStoresComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments("Viewer", "viewer", true)]
   [Arguments("  CustomRole  ", "CUSTOMROLE", true)]
   [Arguments("NonExistent", "nonexistent", false)]
   public async Task InMemoryRoleStoreSupportsCaseInsensitiveLookupFallbackAndMonotonicRevision(
      string setName,
      string queryName,
      bool shouldExist)
   {
      var store = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var rev0 = store.Revision;

      if (shouldExist)
      {
         store.SetRole(setName, DomainProjectPermissionMask.Deploy, "acme", explicitDenyMask: DomainProjectPermissionMask.Delete);
         var rev1 = store.Revision;
         await Assert.That(rev1).IsGreaterThan(rev0);

         await Assert.That(store.TryGetRoleMask(queryName.AsSpan(), out var mask, "acme")).IsTrue();
         await Assert.That(store.TryGetRoleDenyMask(queryName.AsSpan(), out var deny, "acme")).IsTrue();
         await Assert.That(mask.HasAll(DomainProjectPermissionMask.Deploy)).IsTrue();
         await Assert.That(deny.HasAll(DomainProjectPermissionMask.Delete)).IsTrue();

         var removed = store.RemoveRole(queryName, "acme");
         await Assert.That(removed).IsTrue();
         await Assert.That(store.Revision).IsGreaterThan(rev1);
      }
      else
      {
         await Assert.That(store.TryGetRoleMask(queryName.AsSpan(), out _, "acme")).IsFalse();
         await Assert.That(store.RemoveRole(queryName, "acme")).IsFalse();
      }
   }

   [Test]
   [Arguments("   ")]
   [Arguments("bad\ntenant")]
   [Arguments("bad\ttenant")]
   public async Task InMemoryStoresRejectInvalidTenantIdentifiers(string badTenant)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var roles = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var elevations = new InMemoryMfaElevationStore(clock);

      var roleThrew = false;
      var groupThrew = false;
      var overrideThrew = false;
      var mfaThrew = false;

      try { roles.SetRole("R1", DomainProjectPermissionMask.Read, badTenant); } catch (ArgumentException) { roleThrew = true; }
      try { await memberships.UpsertGroupAsync("g1", "G1", badTenant); } catch (ArgumentException) { groupThrew = true; }
      try { await overrides.SetSubjectOverrideAsync("u1", DomainProjectPermissionMask.Read, tenantId: badTenant); } catch (ArgumentException) { overrideThrew = true; }
      try { await elevations.GrantElevationAsync("u1", TimeSpan.FromMinutes(5), tenantId: badTenant); } catch (ArgumentException) { mfaThrew = true; }

      await Assert.That(roleThrew).IsTrue();
      await Assert.That(groupThrew).IsTrue();
      await Assert.That(overrideThrew).IsTrue();
      await Assert.That(mfaThrew).IsTrue();
   }

   [Test]
   public async Task InMemoryMembershipStoreCrudListScopeFilterAndDeletionWorkCleanly()
   {
      var clock = new PermissionsTestClock(BaseTime);
      var store = new InMemoryPermissionMembershipStore(clock);

      await store.UpsertGroupAsync("g:org", "Org Group", "acme", PermissionScope.Organization("acme"));
      await store.UpsertGroupAsync("g:proj", "Proj Group", "acme", PermissionScope.Project("p1"), parentGroupId: "g:org");
      await store.AddMemberToGroupAsync("g:proj", "u1", "acme", expiresAtUtc: BaseTime.AddMinutes(10));
      await store.AddMemberToGroupAsync("g:proj", "u2", "acme");

      var allGroups = await store.ListGroupsAsync("acme");
      var projGroups = await store.ListGroupsAsync("acme", PermissionScope.Project("p1"));
      var fetched = await store.GetGroupAsync("g:proj", "acme");
      var members = await store.ListGroupMembersAsync("g:proj", "acme");

      await Assert.That(allGroups.Count).IsEqualTo(2);
      await Assert.That(projGroups.Count).IsEqualTo(1);
      await Assert.That(fetched).IsNotNull();
      await Assert.That(fetched!.ParentGroupId).IsEqualTo("g:org");
      await Assert.That(members.Count).IsEqualTo(2);

      clock.Advance(TimeSpan.FromMinutes(10));
      var membersAfterExpiry = await store.ListGroupMembersAsync("g:proj", "acme");
      await Assert.That(membersAfterExpiry.Count).IsEqualTo(1);
      await Assert.That(membersAfterExpiry[0]).IsEqualTo("u2");

      await Assert.That(await store.RemoveMemberFromGroupAsync("g:proj", "u2", "acme")).IsTrue();
      await Assert.That(await store.RemoveMemberFromGroupAsync("g:proj", "u2", "acme")).IsFalse();

      await Assert.That(await store.DeleteGroupAsync("g:org", "acme")).IsTrue();
      await Assert.That((await store.GetGroupAsync("g:proj", "acme"))!.ParentGroupId).IsNull();
      await Assert.That(await store.DeleteGroupAsync("g:org", "acme")).IsFalse();
   }

   [Test]
   [Arguments(0)]
   [Arguments(-5)]
   public async Task InMemoryMembershipAndOverrideStoresRejectNonFutureExpiries(int offsetSeconds)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var badExpiry = BaseTime.AddSeconds(offsetSeconds);

      var memberThrew = false;
      var roleThrew = false;
      var overrideThrew = false;

      try { await memberships.AddMemberToGroupAsync("g1", "u1", "acme", badExpiry); } catch (ArgumentOutOfRangeException) { memberThrew = true; }
      try { await memberships.AssignRoleToSubjectAsync("u1", "Viewer", "acme", expiresAtUtc: badExpiry); } catch (ArgumentOutOfRangeException) { roleThrew = true; }
      try { await overrides.SetSubjectOverrideAsync("u1", DomainProjectPermissionMask.Read, tenantId: "acme", expiresAtUtc: badExpiry); } catch (ArgumentOutOfRangeException) { overrideThrew = true; }

      await Assert.That(memberThrew).IsTrue();
      await Assert.That(roleThrew).IsTrue();
      await Assert.That(overrideThrew).IsTrue();
   }

   [Test]
   public async Task InMemoryOverrideStoreClearsOnEmptyMasksAndUnionsSubjectAndGroupAcrossScopes()
   {
      var clock = new PermissionsTestClock(BaseTime);
      var store = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);

      var rev0 = store.Revision;
      await store.SetSubjectOverrideAsync("u1", DomainProjectPermissionMask.Deploy, tenantId: "acme", scope: PermissionScope.Project("p1"));
      await store.SetGroupOverrideAsync("g1", DomainProjectPermissionMask.Secrets, DomainProjectPermissionMask.Delete, tenantId: "acme", scope: PermissionScope.Global);
      var rev1 = store.Revision;

      await Assert.That(rev1).IsGreaterThan(rev0);

      string[] groups = ["g1"];
      var res = await store.ResolveOverridesAsync("u1", groups, "acme", PermissionScope.Chain(PermissionScope.Project("p1")));
      await Assert.That(res.AdditionalGrants.HasAll(DomainProjectPermissionMask.Deploy | DomainProjectPermissionMask.Secrets)).IsTrue();
      await Assert.That(res.ExplicitDenies.HasAll(DomainProjectPermissionMask.Delete)).IsTrue();

      await store.SetSubjectOverrideAsync("u1", DomainProjectPermissionMask.Empty, DomainProjectPermissionMask.Empty, tenantId: "acme", scope: PermissionScope.Project("p1"));
      var afterClear = await store.ResolveOverridesAsync("u1", groups, "acme", PermissionScope.Chain(PermissionScope.Project("p1")));
      await Assert.That(afterClear.AdditionalGrants.HasAll(DomainProjectPermissionMask.Deploy)).IsFalse();
      await Assert.That(afterClear.AdditionalGrants.HasAll(DomainProjectPermissionMask.Secrets)).IsTrue();

      await Assert.That(await store.RemoveGroupOverrideAsync("g1", "acme", PermissionScope.Global)).IsTrue();
      await Assert.That(await store.RemoveGroupOverrideAsync("g1", "acme", PermissionScope.Global)).IsFalse();
   }

   [Test]
   [Arguments(0)]
   [Arguments(-1)]
   public async Task InMemoryMfaElevationStoreRejectsNonPositiveDurationAndSupportsRevocationFilters(int badSeconds)
   {
      var clock = new PermissionsTestClock(BaseTime);
      var store = new InMemoryMfaElevationStore(clock);

      var threw = false;

      try
      {
         await store.GrantElevationAsync("u1", TimeSpan.FromSeconds(badSeconds), "acme", "s1");
      }
      catch (ArgumentOutOfRangeException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();

      await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(10), "acme", "s1", PermissionScope.Project("p1"), "totp");
      clock.Advance(TimeSpan.FromMinutes(1));
      await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(15), "acme", "s1", PermissionScope.Global, "webauthn");
      await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(20), "acme", "s2", PermissionScope.Project("p1"), "totp");

      var best = await store.GetActiveElevationAsync("u1", "acme", "s1", PermissionScope.Chain(PermissionScope.Project("p1")));
      await Assert.That(best).IsNotNull();
      await Assert.That(best!.Method).IsEqualTo("webauthn");

      var revokedSessionScope = await store.RevokeElevationAsync("u1", "acme", "s1", PermissionScope.Global);
      await Assert.That(revokedSessionScope).IsTrue();

      var fallbackProj = await store.GetActiveElevationAsync("u1", "acme", "s1", PermissionScope.Chain(PermissionScope.Project("p1")));
      await Assert.That(fallbackProj).IsNotNull();
      await Assert.That(fallbackProj!.Method).IsEqualTo("totp");

      var revokedAll = await store.RevokeElevationAsync("u1", "acme");
      await Assert.That(revokedAll).IsTrue();
      await Assert.That(await store.GetActiveElevationAsync("u1", "acme", "s2", PermissionScope.Chain(PermissionScope.Project("p1")))).IsNull();
   }

   [Test]
   public async Task InMemoryMfaElevationStoreRespectsCancellationTokens()
   {
      var store = new InMemoryMfaElevationStore(new PermissionsTestClock(BaseTime));
      using var cts = new CancellationTokenSource();
      cts.Cancel();

      var grantCanceled = false;
      var getCanceled = false;
      var revokeCanceled = false;

      try { await store.GrantElevationAsync("u1", TimeSpan.FromMinutes(5), ct: cts.Token); } catch (OperationCanceledException) { grantCanceled = true; }
      try { await store.GetActiveElevationAsync("u1", ct: cts.Token); } catch (OperationCanceledException) { getCanceled = true; }
      try { await store.RevokeElevationAsync("u1", ct: cts.Token); } catch (OperationCanceledException) { revokeCanceled = true; }

      await Assert.That(grantCanceled).IsTrue();
      await Assert.That(getCanceled).IsTrue();
      await Assert.That(revokeCanceled).IsTrue();
   }
}
