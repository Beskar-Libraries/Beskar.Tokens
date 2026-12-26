using Beskar.Permissions.EntityFrameworkCore.Entities;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCoreRolePermissionStoreTests
{
   [Test]
   public async Task RoleOverridesPersistAcrossIndependentStoreInstancesAndRefreshCleanly()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var writer = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project",
         timeProvider: clock);

      var reader = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project",
         timeProvider: clock);

      await writer.SetRoleAsync(
         "Contributor",
         EfProjectPermissionMask.Read | EfProjectPermissionMask.Write | EfProjectPermissionMask.Deploy,
         tenantId: "acme");

      await reader.RefreshAsync();

      var coldReader = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project",
         timeProvider: clock);

      var fromWriter = writer.ResolveRoles(["Contributor"], "acme");
      var fromReader = reader.ResolveRoles(["Contributor"], "acme");
      var fromCold = coldReader.ResolveRoles(["Contributor"], "acme");
      var otherTenant = coldReader.ResolveRoles(["Contributor"], "other");

      await Assert.That(fromWriter.HasAll(EfProjectPermissionMask.Deploy)).IsTrue();
      await Assert.That(fromReader).IsEqualTo(fromWriter);
      await Assert.That(fromCold).IsEqualTo(fromWriter);
      await Assert.That(otherTenant.HasAll(EfProjectPermissionMask.Deploy)).IsFalse();
      await Assert.That(otherTenant.HasAll(EfProjectPermissionMask.Write)).IsTrue();
   }

   [Test]
   public async Task RemovingRoleOverrideRevertsToCompileTimeRoleDefinition()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project");

      await store.SetRoleAsync("Viewer", EfProjectPermissionMask.Read | EfProjectPermissionMask.Secrets, tenantId: "acme");
      await Assert.That(store.ResolveRoles(["Viewer"], "acme").HasAll(EfProjectPermissionMask.Secrets)).IsTrue();

      var removed = await store.RemoveRoleAsync("Viewer", tenantId: "acme");
      var cold = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project");

      var reverted = cold.ResolveRoles(["Viewer"], "acme");

      await Assert.That(removed).IsTrue();
      await Assert.That(reverted.HasAll(EfProjectPermissionMask.Read)).IsTrue();
      await Assert.That(reverted.HasAll(EfProjectPermissionMask.Secrets)).IsFalse();
   }

   [Test]
   public async Task ExplicitRoleDenyMaskPersistsAndEnforcesAcrossColdHydration()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var writer = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project");

      await writer.SetRoleAsync(
         "TempAdmin",
         EfProjectPermissionMask.All,
         tenantId: "acme",
         explicitDenyMask: EfProjectPermissionMask.Delete | EfProjectPermissionMask.Secrets);

      var cold = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project");

      cold.ResolveRolesWithDenies(["TempAdmin"], out var grants, out var denies, "acme");

      await Assert.That(grants.HasAll(EfProjectPermissionMask.Deploy)).IsTrue();
      await Assert.That(grants.HasAny(EfProjectPermissionMask.Delete)).IsFalse();
      await Assert.That(denies.HasAll(EfProjectPermissionMask.Delete | EfProjectPermissionMask.Secrets)).IsTrue();
   }

   [Test]
   public async Task CorruptedPersistedRoleMaskFailsClosedWithInvalidOperationException()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      await using (var ctx = db.CreateDbContext())
      {
         ctx.PermissionRoles.Add(new PermissionRoleEntity
         {
            KeyHash = PermissionEntityKeyHash.ForRole("Project", "acme", "CORRUPTED"),
            PermissionSet = "Project",
            TenantId = "acme",
            RoleName = "Corrupted",
            NormalizedRoleName = "CORRUPTED",
            AllowMaskCompact = "m1.AQ",
            DenyMaskCompact = "INVALID-CORRUPT-MASK",
            UpdatedAtUtcTicks = 100
         });
         await ctx.SaveChangesAsync();
      }

      var store = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project");

      var threw = false;

      try
      {
         await store.RefreshAsync();
      }
      catch (InvalidOperationException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task Supports512BitRoleMasksAndCaseSensitiveTenantIsolationInSqlite()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreRolePermissionStore<EfScale512PermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfScale512PermissionCatalog.Instance,
         permissionSetName: "Scale512");

      var customMask = EfScale512PermissionMask.Low | EfScale512PermissionMask.Mid | EfScale512PermissionMask.HighStart | EfScale512PermissionMask.HighEnd;
      await store.SetRoleAsync("MegaRole", customMask, tenantId: "Acme");

      var cold = new EfCoreRolePermissionStore<EfScale512PermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfScale512PermissionCatalog.Instance,
         permissionSetName: "Scale512");

      var upper = cold.ResolveRoles(["MegaRole"], "Acme");
      var lower = cold.ResolveRoles(["MegaRole"], "acme");

      await Assert.That(upper).IsEqualTo(customMask);
      await Assert.That(lower.IsEmpty).IsTrue();
   }
}
