using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionStoreMemoryLeakTests
{
   [Test]
   public async Task InMemoryRolePermissionStoreReclaimsEmptyTenantBucketsAndStaysRaceFreeUnderConcurrency()
   {
      var catalog = new SmallAppPermissionCatalog();
      var store = new InMemoryRolePermissionStore<SmallAppPermissionMask>(catalog);

      for (var i = 0; i < 400; i++)
      {
         var tenant = $"ephemeral-tenant-{i}";
         store.SetRole("CustomRoleA", SmallAppPermissionMask.OrdersRead, tenant);
         store.SetRole("CustomRoleB", SmallAppPermissionMask.BillingRead, tenant);
      }

      await Assert.That(store.TenantBucketCount).IsEqualTo(400);

      for (var i = 0; i < 400; i++)
      {
         var tenant = $"ephemeral-tenant-{i}";
         await Assert.That(store.RemoveRole("CustomRoleA", tenant)).IsTrue();
         await Assert.That(store.TenantBucketCount).IsEqualTo(400 - i);
         await Assert.That(store.RemoveRole("CustomRoleB", tenant)).IsTrue();
      }

      await Assert.That(store.TenantBucketCount).IsEqualTo(0);

      var tasks = new Task[8];

      for (var t = 0; t < tasks.Length; t++)
      {
         var workerId = t;
         tasks[t] = Task.Run(() =>
         {
            for (var iter = 0; iter < 250; iter++)
            {
               var tenant = $"race-tenant-{iter % 16}";
               var role = $"Role-{workerId}";
               store.SetRole(role, SmallAppPermissionMask.OrdersWrite, tenant);
               _ = store.TryGetRoleMask(role.AsSpan(), out _, tenant);
               store.RemoveRole(role, tenant);
            }
         });
      }

      await Task.WhenAll(tasks);
      await Assert.That(store.TenantBucketCount).IsEqualTo(0);
   }

   [Test]
   public async Task TimedElevationsMembershipsAndOverridesReclaimExpiredEntriesAcrossEphemeralTenants()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
      var elevationStore = new InMemoryMfaElevationStore(clock, maxEntries: 64, maxEntriesPerTenant: 16);
      var membershipStore = new InMemoryPermissionMembershipStore(clock);
      var overrideStore = new InMemorySubjectPermissionOverrideStore<SmallAppPermissionMask>(clock);

      for (var wave = 0; wave < 4; wave++)
      {
         var exp = clock.GetUtcNow().AddMinutes(5);

         for (var i = 0; i < 80; i++)
         {
            var tenant = $"t-{wave}-{i}";
            var subject = $"u-{i}";
            var group = $"g-{i}";

            await elevationStore.GrantElevationAsync(subject, TimeSpan.FromMinutes(5), tenant);
            await membershipStore.AddMemberToGroupAsync(group, subject, tenant, exp);
            await membershipStore.AssignRoleToSubjectAsync(subject, "Viewer", tenant, PermissionScope.Global, exp);
            await overrideStore.SetSubjectOverrideAsync(
               subject,
               SmallAppPermissionMask.OrdersWrite,
               default,
               tenant,
               PermissionScope.Global,
               exp);
         }

         clock.Advance(TimeSpan.FromMinutes(10));
      }

      var freshExp = clock.GetUtcNow().AddMinutes(30);
      await membershipStore.AddMemberToGroupAsync("g-final", "u-final", "t-final", freshExp);
      await overrideStore.SetSubjectOverrideAsync("u-final", SmallAppPermissionMask.BillingRead, default, "t-final", PermissionScope.Global, freshExp);

      var expiredElevation = await elevationStore.GetActiveElevationAsync("u-0", "t-0-0");
      var expiredMemberships = await membershipStore.ResolveMembershipsAsync("u-0", "t-0-0");
      var expiredOverrides = await overrideStore.ResolveOverridesAsync("u-0", ReadOnlyMemory<string>.Empty, "t-0-0");

      var activeMemberships = await membershipStore.ResolveMembershipsAsync("u-final", "t-final");
      var activeOverrides = await overrideStore.ResolveOverridesAsync("u-final", ReadOnlyMemory<string>.Empty, "t-final");

      await Assert.That(expiredElevation).IsNull();
      await Assert.That(expiredMemberships.GroupIds.Length).IsEqualTo(0);
      await Assert.That(expiredMemberships.RoleNames.Length).IsEqualTo(0);
      await Assert.That(expiredOverrides.AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(activeMemberships.GroupIds).Contains("g-final");
      await Assert.That(activeOverrides.AdditionalGrants).IsEqualTo(SmallAppPermissionMask.BillingRead);
   }
}
