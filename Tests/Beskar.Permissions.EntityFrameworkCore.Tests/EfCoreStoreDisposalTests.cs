using System.Runtime.CompilerServices;
using Beskar.Permissions.EntityFrameworkCore.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCoreStoreDisposalTests
{
   [Test]
   public async Task EfCoreMembershipAndRoleStoresDisposeIdempotentlyAndRejectPostDisposeWrites()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(
         static opts => new BeskarPermissionsDbContext(opts));
      var clock = new EfTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));

      var membershipStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var roleStore = new EfCoreRolePermissionStore<EfOrgPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         new EfOrgPermissionCatalog(),
         "org-disposal",
         clock);

      await membershipStore.UpsertGroupAsync("team-a", "Team A", "tenant-1");
      await roleStore.SetRoleAsync("CustomAdmin", EfOrgPermissionMask.Settings, "tenant-1");

      membershipStore.Dispose();
      membershipStore.Dispose();
      roleStore.Dispose();
      roleStore.Dispose();

      var membershipThrew = false;

      try
      {
         await membershipStore.UpsertGroupAsync("team-b", "Team B", "tenant-1");
      }
      catch (ObjectDisposedException)
      {
         membershipThrew = true;
      }

      var roleThrew = false;

      try
      {
         await roleStore.SetRoleAsync("CustomAfterDispose", EfOrgPermissionMask.Billing, "tenant-1");
      }
      catch (ObjectDisposedException)
      {
         roleThrew = true;
      }

      await Assert.That(membershipThrew).IsTrue();
      await Assert.That(roleThrew).IsTrue();
   }

   [Test]
   public async Task ServiceProviderDisposalReleasesEfCoreSingletonStoresForGarbageCollection()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(
         static opts => new BeskarPermissionsDbContext(opts));

      var refs = await BuildUseAndDisposeEfDiContainerAsync(db.Factory);
      var collected = false;

      for (var attempt = 0; attempt < 10; attempt++)
      {
         GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
         GC.WaitForPendingFinalizers();
         GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

         if (!refs.Provider.IsAlive && !refs.Membership.IsAlive && !refs.Roles.IsAlive)
         {
            collected = true;
            break;
         }

         await Task.Delay(25);
      }

      await Assert.That(collected).IsTrue();
   }

   [MethodImpl(MethodImplOptions.NoInlining)]
   private static async Task<(WeakReference Provider, WeakReference Membership, WeakReference Roles)> BuildUseAndDisposeEfDiContainerAsync(
      IDbContextFactory<BeskarPermissionsDbContext> factory)
   {
      var services = new ServiceCollection();
      services.AddSingleton(factory);
      services.AddBeskarPermissionSetEntityFrameworkCore<EfOrgPermissionMask, EfOrgPermissionCatalog, BeskarPermissionsDbContext>("org-gc");

      var provider = services.BuildServiceProvider();
      var membership = provider.GetRequiredService<EfCorePermissionMembershipStore<BeskarPermissionsDbContext>>();
      var roles = provider.GetRequiredService<EfCoreRolePermissionStore<EfOrgPermissionMask, BeskarPermissionsDbContext>>();

      await membership.UpsertGroupAsync("g-gc", "GC Group", "t-gc");
      await roles.SetRoleAsync("GcRole", EfOrgPermissionMask.List, "t-gc");

      var refs = (new WeakReference(provider), new WeakReference(membership), new WeakReference(roles));
      await provider.DisposeAsync();
      return refs;
   }
}
