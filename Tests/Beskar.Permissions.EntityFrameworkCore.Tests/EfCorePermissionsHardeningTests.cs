using System.Globalization;
using System.Reflection;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCorePermissionsHardeningTests
{
   [Test]
   public async Task DeletingGroupRemovesOrphanedGroupOverridesAcrossPermissionSets()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var projectOverrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var orgOverrides = new EfCoreSubjectPermissionOverrideStore<EfOrgPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Org", clock);

      await memberships.UpsertGroupAsync("team:ops", "Operations", "acme");
      await projectOverrides.SetGroupOverrideAsync(
         "team:ops",
         EfProjectPermissionMask.Deploy,
         explicitDenies: EfProjectPermissionMask.Delete,
         tenantId: "acme");
      await orgOverrides.SetGroupOverrideAsync(
         "team:ops",
         EfOrgPermissionMask.Billing,
         tenantId: "acme");

      var deleted = await memberships.DeleteGroupAsync("team:ops", "acme");
      await Assert.That(deleted).IsTrue();

      await memberships.UpsertGroupAsync("team:ops", "Recreated Operations", "acme");

      string[] groups = ["team:ops"];
      var projAfter = await projectOverrides.ResolveOverridesAsync("user:new", groups, "acme");
      var orgAfter = await orgOverrides.ResolveOverridesAsync("user:new", groups, "acme");

      await Assert.That(projAfter.AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(projAfter.ExplicitDenies.IsEmpty).IsTrue();
      await Assert.That(orgAfter.AdditionalGrants.IsEmpty).IsTrue();
   }

   [Test]
   public async Task TopDownAndReparentGroupHierarchyRespectsMaxDepthLimit()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      await using var topDownDb = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var topDownStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(topDownDb.Factory, clock);

      var topDownThrew = false;

      try
      {
         for (var i = 34; i >= 1; i--)
         {
            await topDownStore.UpsertGroupAsync(
               string.Create(CultureInfo.InvariantCulture, $"top:{i}"),
               string.Create(CultureInfo.InvariantCulture, $"Top {i}"),
               "acme",
               parentGroupId: string.Create(CultureInfo.InvariantCulture, $"top:{i - 1}"));
         }

         await topDownStore.UpsertGroupAsync("top:0", "Top 0", "acme");
      }
      catch (InvalidOperationException)
      {
         topDownThrew = true;
      }

      await Assert.That(topDownThrew).IsTrue();

      await using var reparentDb = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var reparentStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(reparentDb.Factory, clock);

      await reparentStore.UpsertGroupAsync("a:0", "A0", "acme");

      for (var i = 1; i <= 17; i++)
      {
         await reparentStore.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"a:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"A{i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"a:{i - 1}"));
      }

      await reparentStore.UpsertGroupAsync("b:0", "B0", "acme");

      for (var i = 1; i <= 17; i++)
      {
         await reparentStore.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"b:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"B{i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"b:{i - 1}"));
      }

      var reparentThrew = false;

      try
      {
         await reparentStore.UpsertGroupAsync("b:0", "B0", "acme", parentGroupId: "a:17");
      }
      catch (InvalidOperationException)
      {
         reparentThrew = true;
      }

      await Assert.That(reparentThrew).IsTrue();
   }

   [Test]
   public async Task MfaElevationStoreRejectsWhitespaceSessionIdAndIndexesExpiry()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      var grantThrew = false;

      try
      {
         await store.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(10), tenantId: "acme", sessionId: "   ");
      }
      catch (ArgumentException)
      {
         grantThrew = true;
      }

      var getThrew = false;

      try
      {
         _ = await store.GetActiveElevationAsync("user:alice", tenantId: "acme", sessionId: "   ");
      }
      catch (ArgumentException)
      {
         getThrew = true;
      }

      var revokeThrew = false;

      try
      {
         _ = await store.RevokeElevationAsync("user:alice", tenantId: "acme", sessionId: "   ");
      }
      catch (ArgumentException)
      {
         revokeThrew = true;
      }

      await Assert.That(grantThrew).IsTrue();
      await Assert.That(getThrew).IsTrue();
      await Assert.That(revokeThrew).IsTrue();

      await using var ctx = db.CreateDbContext();
      var entityType = ctx.Model.FindEntityType(typeof(MfaElevationEntity));
      var hasStandaloneExpiryIndex = entityType is not null
         && entityType.GetIndexes().Any(static idx =>
            idx.Properties.Count == 1
            && string.Equals(idx.Properties[0].Name, nameof(MfaElevationEntity.ExpiresAtUtcTicks), StringComparison.Ordinal));

      await Assert.That(hasStandaloneExpiryIndex).IsTrue();
   }

   [Test]
   public async Task RoleAndOverrideStoresUseFullDefaultPermissionSetNameMonotonicRevisionAndInputValidation()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var roleStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         timeProvider: clock);
      var overrideStore = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         timeProvider: clock);
      var membershipStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await Assert.That(roleStore.PermissionSetName).IsEqualTo(typeof(EfProjectPermissionMask).FullName);
      await Assert.That(overrideStore.PermissionSetName).IsEqualTo(typeof(EfProjectPermissionMask).FullName);

      var rev0 = roleStore.Revision;
      await roleStore.SetRoleAsync("Custom", EfProjectPermissionMask.Deploy, "acme");
      var rev1 = roleStore.Revision;
      await roleStore.RefreshAsync();
      var rev2 = roleStore.Revision;
      await roleStore.RemoveRoleAsync("Custom", "acme");
      var rev3 = roleStore.Revision;
      await roleStore.RefreshAsync();
      var rev4 = roleStore.Revision;

      await Assert.That(rev1).IsGreaterThan(rev0);
      await Assert.That(rev2).IsGreaterThanOrEqualTo(rev1);
      await Assert.That(rev3).IsGreaterThan(rev2);
      await Assert.That(rev4).IsGreaterThanOrEqualTo(rev3);

      var roleWhitespaceTenantThrew = false;

      try
      {
         await roleStore.SetRoleAsync("Custom", EfProjectPermissionMask.Read, tenantId: "   ");
      }
      catch (ArgumentException)
      {
         roleWhitespaceTenantThrew = true;
      }

      var overrideWhitespaceTenantThrew = false;

      try
      {
         await overrideStore.SetSubjectOverrideAsync("user:1", EfProjectPermissionMask.Read, tenantId: "   ");
      }
      catch (ArgumentException)
      {
         overrideWhitespaceTenantThrew = true;
      }

      var membershipWhitespaceTenantThrew = false;

      try
      {
         await membershipStore.UpsertGroupAsync("g1", "Group 1", tenantId: "   ");
      }
      catch (ArgumentException)
      {
         membershipWhitespaceTenantThrew = true;
      }

      var oversizedDisplayNameThrew = false;

      try
      {
         await membershipStore.UpsertGroupAsync("g2", new string('a', 257), tenantId: "acme");
      }
      catch (ArgumentException)
      {
         oversizedDisplayNameThrew = true;
      }

      var oversizedReasonThrew = false;

      try
      {
         await overrideStore.SetSubjectOverrideAsync("user:1", EfProjectPermissionMask.Read, tenantId: "acme", reason: new string('r', 513));
      }
      catch (ArgumentException)
      {
         oversizedReasonThrew = true;
      }

      var oversizedSetNameThrew = false;

      try
      {
         _ = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
            db.Factory,
            EfProjectPermissionCatalog.Instance,
            permissionSetName: new string('s', 129));
      }
      catch (ArgumentException)
      {
         oversizedSetNameThrew = true;
      }

      await Assert.That(roleWhitespaceTenantThrew).IsTrue();
      await Assert.That(overrideWhitespaceTenantThrew).IsTrue();
      await Assert.That(membershipWhitespaceTenantThrew).IsTrue();
      await Assert.That(oversizedDisplayNameThrew).IsTrue();
      await Assert.That(oversizedReasonThrew).IsTrue();
      await Assert.That(oversizedSetNameThrew).IsTrue();
   }

   [Test]
   public async Task RoleRefreshCannotResurrectConcurrentlyRevokedRole()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      var interceptor = new RefreshSelectGateInterceptor();

      var connectionString = $"DataSource=beskar_refresh_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchorConnection = new SqliteConnection(connectionString);
      await anchorConnection.OpenAsync();

      var options = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(options))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var factory = new DelegateDbContextFactory(options);
      var store = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         factory,
         EfProjectPermissionCatalog.Instance,
         permissionSetName: "Project",
         timeProvider: clock);

      await store.SetRoleAsync("TempAdmin", EfProjectPermissionMask.Delete, "acme");
      await Assert.That(store.ResolveRoles(["TempAdmin"], "acme").HasAll(EfProjectPermissionMask.Delete)).IsTrue();

      interceptor.Arm();
      var refreshTask = store.RefreshAsync().AsTask();
      await interceptor.WaitForRefreshSelectAsync();

      var removeTask = store.RemoveRoleAsync("TempAdmin", "acme").AsTask();
      await Task.WhenAny(removeTask, refreshTask);
      interceptor.ReleaseRefresh();
      await Task.WhenAll(refreshTask, removeTask);

      var resolvedAfter = store.ResolveRoles(["TempAdmin"], "acme");
      await Assert.That(resolvedAfter.HasAny(EfProjectPermissionMask.Delete)).IsFalse();
   }

   [Test]
   public async Task EfCoreModelUsesCanonicalTableNamesSupportsSubclassingAndHonorsAuditAllowedChecks()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      await using var hostDb = await SqliteTestDatabase<HostAppDbContext>.CreateAsync(static o => new HostAppDbContext(o));

      await using (var ctx = hostDb.CreateDbContext())
      {
         await Assert.That(ctx.Model.FindEntityType(typeof(PermissionRoleEntity))?.GetTableName()).IsEqualTo("PermissionRoles");
         await Assert.That(ctx.Model.FindEntityType(typeof(PermissionGroupEntity))?.GetTableName()).IsEqualTo("PermissionGroups");
         await Assert.That(ctx.Model.FindEntityType(typeof(PermissionGroupMemberEntity))?.GetTableName()).IsEqualTo("PermissionGroupMembers");
         await Assert.That(ctx.Model.FindEntityType(typeof(PermissionRoleAssignmentEntity))?.GetTableName()).IsEqualTo("PermissionRoleAssignments");
         await Assert.That(ctx.Model.FindEntityType(typeof(PermissionOverrideEntity))?.GetTableName()).IsEqualTo("PermissionOverrides");
         await Assert.That(ctx.Model.FindEntityType(typeof(MfaElevationEntity))?.GetTableName()).IsEqualTo("MfaElevations");
      }

      var protectedCtor = typeof(BeskarPermissionsDbContext).GetConstructor(
         BindingFlags.Instance | BindingFlags.NonPublic,
         binder: null,
         types: [typeof(DbContextOptions)],
         modifiers: null);
      await Assert.That(protectedCtor).IsNotNull();
      await Assert.That(protectedCtor!.IsFamily).IsTrue();

      await using var derivedDb = await SqliteTestDatabase<DerivedPermissionsDbContext>.CreateAsync(static o => new DerivedPermissionsDbContext(o));

      await using (var derivedCtx = derivedDb.CreateDbContext())
      {
         derivedCtx.Projects.Add(new HostProjectRecord { Id = "p1", Name = "Derived" });
         await derivedCtx.SaveChangesAsync();
         await Assert.That(await derivedCtx.Projects.CountAsync()).IsEqualTo(1);
         await Assert.That(derivedCtx.Model.FindEntityType(typeof(PermissionRoleEntity))?.GetTableName()).IsEqualTo("PermissionRoles");
      }

      var observer = new CapturingPermissionAuditObserver();
      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddSingleton(hostDb.Factory);
      services.AddSingleton<IPermissionAuditObserver>(observer);
      services.AddBeskarPermissionSet<EfProjectPermissionMask, EfProjectPermissionCatalog>(auditAllowedChecks: false);
      services.AddBeskarPermissionSetEntityFrameworkCore<EfProjectPermissionMask, EfProjectPermissionCatalog, HostAppDbContext>(
         permissionSetName: "Project",
         auditAllowedChecks: true);

      await using var provider = services.BuildServiceProvider();
      var evaluator = provider.GetRequiredService<IScopedPermissionEvaluator<EfProjectPermissionMask>>();
      var memberships = provider.GetRequiredService<IPermissionMembershipStore>();

      await memberships.AssignRoleToSubjectAsync("user:aud", "Viewer", "acme");

      var decision = await evaluator.EvaluateAsync(new()
      {
         IsAuthenticated = true,
         SubjectId = "user:aud",
         TenantId = "acme",
         RequiredMask = EfProjectPermissionMask.Read
      });

      await Assert.That(decision.IsAllowed).IsTrue();
      await Assert.That(observer.Snapshot().Length).IsEqualTo(1);
      await Assert.That(observer.Snapshot()[0].IsAllowed).IsTrue();
   }

   [Test]
   public async Task BoundedBatchPruningAndConcurrentPruneRevokeCompleteWithoutConcurrencyExceptions()
   {
      var start = new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      var connectionString = $"DataSource=beskar_prune_batch_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchorConnection = new SqliteConnection(connectionString);
      await anchorConnection.OpenAsync();

      var options = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(options))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var factory = new DelegateDbContextFactory(options);
      var storeA = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(factory, clock);
      var storeB = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(factory, clock);

      for (var i = 0; i < 25; i++)
      {
         await storeA.GrantElevationAsync(
            string.Create(CultureInfo.InvariantCulture, $"user:{i}"),
            TimeSpan.FromMinutes(5),
            tenantId: "acme",
            sessionId: string.Create(CultureInfo.InvariantCulture, $"sess:{i}"));
      }

      await storeA.GrantElevationAsync("user:active", TimeSpan.FromHours(2), tenantId: "acme", sessionId: "sess:active");

      clock.Advance(TimeSpan.FromMinutes(10));

      var pruneTaskA = storeA.PruneExpiredAsync(batchSize: 4).AsTask();
      var pruneTaskB = storeB.PruneExpiredAsync(batchSize: 3).AsTask();
      var revokeTask = Task.Run(async () =>
      {
         for (var i = 0; i < 10; i++)
         {
            _ = await storeB.RevokeElevationAsync(
               string.Create(CultureInfo.InvariantCulture, $"user:{i}"),
               tenantId: "acme",
               sessionId: string.Create(CultureInfo.InvariantCulture, $"sess:{i}"));
         }
      });

      await Task.WhenAll(pruneTaskA, pruneTaskB, revokeTask);

      await Assert.That(await storeA.PruneExpiredAsync(batchSize: 4)).IsEqualTo(0);
      await Assert.That(await storeA.GetActiveElevationAsync("user:0", "acme", "sess:0")).IsNull();
      await Assert.That(await storeA.GetActiveElevationAsync("user:active", "acme", "sess:active")).IsNotNull();
   }

   [Test]
   public async Task ResolveMembershipsWalksDeepAncestorsIterativelyWithoutLoadingUnrelatedGroups()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await store.UpsertGroupAsync("chain:0", "Chain 0", "acme");

      for (var i = 1; i <= 10; i++)
      {
         await store.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"chain:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"Chain {i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"chain:{i - 1}"));
      }

      for (var i = 0; i < 20; i++)
      {
         await store.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"unrelated:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"Unrelated {i}"),
            "acme");
      }

      await store.AssignRoleToGroupAsync("chain:0", "Owner", "acme");
      await store.AddMemberToGroupAsync("chain:10", "user:deep", "acme");

      var resolved = await store.ResolveMembershipsAsync("user:deep", "acme");

      await Assert.That(resolved.GroupIds.Length).IsEqualTo(11);
      await Assert.That(resolved.GroupIds.Contains("chain:0")).IsTrue();
      await Assert.That(resolved.GroupIds.Contains("chain:10")).IsTrue();
      await Assert.That(resolved.RoleNames.Contains("Owner")).IsTrue();
   }

   private sealed class DelegateDbContextFactory(DbContextOptions<BeskarPermissionsDbContext> options) : IDbContextFactory<BeskarPermissionsDbContext>
   {
      public BeskarPermissionsDbContext CreateDbContext()
         => new(options);
   }
}
