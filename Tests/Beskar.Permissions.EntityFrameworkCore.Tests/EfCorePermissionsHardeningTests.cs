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
using Microsoft.EntityFrameworkCore.Storage;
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

   [Test]
   public async Task RevokeElevationRevokesActiveSessionEvenWhenSiblingRowsConcurrentlyDeleted()
   {
      var start = new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      var connectionString = $"DataSource=beskar_revoke_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var plainFactory = new DelegateDbContextFactory(plainOptions);
      var plainStore = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(plainFactory, clock);

      await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(30), "acme", "sess:active");
      await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(1), "acme", "sess:exp1");
      await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(1), "acme", "sess:exp2");
      await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(1), "acme", "sess:exp3");

      clock.Advance(TimeSpan.FromMinutes(5));

      var selectCount = 0;
      var interceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("MfaElevations", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            var idx = Interlocked.Increment(ref selectCount);

            if (idx <= 3)
            {
               await plainStore.RevokeElevationAsync(
                  "user:alice",
                  "acme",
                  string.Create(CultureInfo.InvariantCulture, $"sess:exp{idx}"));
            }
         },
         maxMatches: 3,
         beforeExecution: false);

      var interceptedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      var interceptedStore = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(interceptedOptions),
         clock);

      var revoked = await interceptedStore.RevokeElevationAsync("user:alice", "acme");
      var remainingActive = await plainStore.GetActiveElevationAsync("user:alice", "acme", "sess:active");

      await Assert.That(revoked).IsTrue();
      await Assert.That(remainingActive).IsNull();
   }

   [Test]
   public async Task PruneExpiredDoesNotDeleteElevationConcurrentlyRefreshedToActive()
   {
      var start = new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      var connectionString = $"DataSource=beskar_prune_refresh_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var plainFactory = new DelegateDbContextFactory(plainOptions);
      var plainStore = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(plainFactory, clock);

      await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(5), "acme", "sess:refreshed");
      await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(5), "acme", "sess:other");

      clock.Advance(TimeSpan.FromMinutes(10));

      var interceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("MfaElevations", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            await plainStore.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(30), "acme", "sess:refreshed");
            await plainStore.RevokeElevationAsync("user:alice", "acme", "sess:other");
         },
         maxMatches: 1,
         beforeExecution: false);

      var interceptedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      var interceptedStore = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(interceptedOptions),
         clock);

      _ = await interceptedStore.PruneExpiredAsync(batchSize: 10);
      var activeAfterPrune = await plainStore.GetActiveElevationAsync("user:alice", "acme", "sess:refreshed");

      await Assert.That(activeAfterPrune).IsNotNull();
   }

   [Test]
   public async Task UpsertGroupCycleRollbackRestoresDisplayNameAndScopeAndCompletesDespiteCallerCancellation()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_cycle_rollback_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var plainFactory = new DelegateDbContextFactory(plainOptions);
      using var plainStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(plainFactory, clock);

      var alphaScope = PermissionScope.Project("alpha");
      await plainStore.UpsertGroupAsync("group:a", "Scoped A", "acme", alphaScope);
      await plainStore.UpsertGroupAsync("group:b", "Group B", "acme", PermissionScope.Global);

      using var cts = new CancellationTokenSource();

      var interceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("PermissionGroups", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("UPDATE", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            await using var rawDb = new BeskarPermissionsDbContext(plainOptions);
            var groupB = await rawDb.PermissionGroups.FirstAsync(g => g.TenantId == "acme" && g.GroupId == "group:b");
            groupB.ParentGroupId = "group:a";
            await rawDb.SaveChangesAsync();
            cts.Cancel();
         },
         maxMatches: 1,
         beforeExecution: false);

      var interceptedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      using var interceptedStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(interceptedOptions),
         clock);

      var threwCycle = false;

      try
      {
         await interceptedStore.UpsertGroupAsync("group:a", "Hijacked Global", "acme", PermissionScope.Global, parentGroupId: "group:b", ct: cts.Token);
      }
      catch (InvalidOperationException)
      {
         threwCycle = true;
      }

      await Assert.That(threwCycle).IsTrue();

      var afterGroupA = await plainStore.GetGroupAsync("group:a", "acme");
      await Assert.That(afterGroupA).IsNotNull();
      await Assert.That(afterGroupA!.ParentGroupId).IsNull();
      await Assert.That(afterGroupA.DisplayName).IsEqualTo("Scoped A");
      await Assert.That(afterGroupA.Scope).IsEqualTo(alphaScope);
   }

   [Test]
   public async Task DisposingRoleAndMembershipStoresDuringInFlightOperationsCompletesCleanlyAndUnblocksWaiters()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_dispose_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var roleEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var roleRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var roleInterceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("PermissionRoles", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            roleEntered.TrySetResult();
            await roleRelease.Task.ConfigureAwait(false);
         },
         maxMatches: 1,
         beforeExecution: false);

      var roleOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(roleInterceptor)
         .Options;

      var roleStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(roleOptions),
         EfProjectPermissionCatalog.Instance,
         "Project",
         clock);

      var inFlightRefresh = roleStore.RefreshAsync().AsTask();
      await roleEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

      var queuedRoleWrite = roleStore.SetRoleAsync("Queued", EfProjectPermissionMask.Read, "acme").AsTask();
      roleStore.Dispose();

      var queuedRoleThrewDisposed = false;

      try
      {
         await queuedRoleWrite.WaitAsync(TimeSpan.FromSeconds(3));
      }
      catch (ObjectDisposedException)
      {
         queuedRoleThrewDisposed = true;
      }

      roleRelease.TrySetResult();
      await inFlightRefresh.WaitAsync(TimeSpan.FromSeconds(3));
      await Assert.That(queuedRoleThrewDisposed).IsTrue();

      var memEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var memRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var memInterceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("PermissionGroups", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            memEntered.TrySetResult();
            await memRelease.Task.ConfigureAwait(false);
         },
         maxMatches: 1,
         beforeExecution: false);

      var memOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(memInterceptor)
         .Options;

      var memStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(memOptions),
         clock);

      var inFlightUpsert = memStore.UpsertGroupAsync("g:inflight", "InFlight", "acme").AsTask();
      await memEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

      var queuedDelete = memStore.DeleteGroupAsync("g:inflight", "acme").AsTask();
      memStore.Dispose();

      var queuedMemThrewDisposed = false;

      try
      {
         await queuedDelete.WaitAsync(TimeSpan.FromSeconds(3));
      }
      catch (ObjectDisposedException)
      {
         queuedMemThrewDisposed = true;
      }

      memRelease.TrySetResult();
      await inFlightUpsert.WaitAsync(TimeSpan.FromSeconds(3));
      await Assert.That(queuedMemThrewDisposed).IsTrue();
   }

   [Test]
   public async Task PrimaryKeysUseFixedWidthKeyHashAndPermissionOverridesIndexesGroupLookup()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      await using var ctx = db.CreateDbContext();

      Type[] entityTypes =
      [
         typeof(PermissionRoleEntity),
         typeof(PermissionGroupEntity),
         typeof(PermissionGroupMemberEntity),
         typeof(PermissionRoleAssignmentEntity),
         typeof(PermissionOverrideEntity),
         typeof(MfaElevationEntity)
      ];

      for (var i = 0; i < entityTypes.Length; i++)
      {
         var et = ctx.Model.FindEntityType(entityTypes[i])!;
         var pk = et.FindPrimaryKey()!;
         await Assert.That(pk.Properties.Count).IsEqualTo(1);
         await Assert.That(pk.Properties[0].Name).IsEqualTo("KeyHash");
         await Assert.That(pk.Properties[0].GetMaxLength()).IsEqualTo(64);
         await Assert.That(pk.Properties[0].IsUnicode()).IsFalse();
      }

      var overrideIndexes = ctx.Model.FindEntityType(typeof(PermissionOverrideEntity))!
         .GetIndexes()
         .Select(static idx => string.Join(',', idx.Properties.Select(static p => p.Name)))
         .ToHashSet(StringComparer.Ordinal);
      await Assert.That(overrideIndexes.Contains("TenantId,PrincipalKind,PrincipalId")).IsTrue();

      var memberIndexes = ctx.Model.FindEntityType(typeof(PermissionGroupMemberEntity))!
         .GetIndexes()
         .Select(static idx => string.Join(',', idx.Properties.Select(static p => p.Name)))
         .ToHashSet(StringComparer.Ordinal);
      await Assert.That(memberIndexes.Contains("TenantId,GroupId")).IsTrue();

      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 10, 0, 0, TimeSpan.Zero));
      var longTenant = new string('t', 128);
      var longSubject = new string('u', 128);
      var longSession = new string('s', 128);
      var longScope = PermissionScope.Project(new string('p', 120));
      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await elevations.GrantElevationAsync(longSubject, TimeSpan.FromMinutes(10), longTenant, longSession, longScope);
      await elevations.GrantElevationAsync("Alice", TimeSpan.FromMinutes(10), "Acme", "SessA", PermissionScope.Project("Alpha"));
      await elevations.GrantElevationAsync("alice", TimeSpan.FromMinutes(10), "acme", "sessa", PermissionScope.Project("alpha"));

      await using var verifyCtx = db.CreateDbContext();
      var allElevations = await verifyCtx.MfaElevations.AsNoTracking().ToListAsync();
      await Assert.That(allElevations.Count).IsEqualTo(3);
      await Assert.That(allElevations.Select(static e => e.KeyHash).Distinct(StringComparer.Ordinal).Count()).IsEqualTo(3);
      await Assert.That(allElevations.All(static e => e.KeyHash.Length == 64)).IsTrue();
   }

   [Test]
   public async Task DeleteGroupSerializesWithMemberWritesAndPreservesProjectIsolation()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_del_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();
      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>().UseSqlite(connectionString).Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var deleteEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var deleteRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var interceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("PermissionGroupMembers", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            deleteEntered.TrySetResult();
            await deleteRelease.Task.ConfigureAwait(false);
         },
         maxMatches: 1,
         beforeExecution: false);

      var gatedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      using var store = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(gatedOptions),
         clock);

      await store.UpsertGroupAsync("proj-alpha:admins", "Alpha Admins", "acme", PermissionScope.Project("alpha"));
      await store.AssignRoleToGroupAsync("proj-alpha:admins", "Admin", "acme");

      var deleteTask = store.DeleteGroupAsync("proj-alpha:admins", "acme").AsTask();
      await deleteEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

      var concurrentAdd = store.AddMemberToGroupAsync("proj-alpha:admins", "user:late", "acme").AsTask();
      await Assert.That(concurrentAdd.IsCompleted).IsFalse();

      deleteRelease.TrySetResult();
      await Assert.That(await deleteTask.WaitAsync(TimeSpan.FromSeconds(5))).IsTrue();
      await concurrentAdd.WaitAsync(TimeSpan.FromSeconds(5));

      using var plainStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(plainOptions),
         clock);
      var betaResolved = await plainStore.ResolveMembershipsAsync(
         "user:late",
         "acme",
         PermissionScope.Chain(PermissionScope.Project("beta")));

      await Assert.That(betaResolved.RoleNames.Contains("Admin")).IsFalse();
   }

   [Test]
   public async Task ConcurrentReparentingRejectsExceedingHierarchyDepthAcrossSeparateContexts()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_depth_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();
      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>().UseSqlite(connectionString).Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      using var setupStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(plainOptions),
         clock);

      for (var i = 0; i < 18; i++)
      {
         await setupStore.UpsertGroupAsync(
            $"a:{i}",
            $"A{i}",
            "acme",
            parentGroupId: i == 0 ? null : $"a:{i - 1}");
         await setupStore.UpsertGroupAsync(
            $"b:{i}",
            $"B{i}",
            "acme",
            parentGroupId: i == 0 ? null : $"b:{i - 1}");
      }

      var interceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("PermissionGroups", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("UPDATE", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            await using var rawDb = new BeskarPermissionsDbContext(plainOptions);
            var a0 = await rawDb.PermissionGroups.FirstAsync(g => g.TenantId == "acme" && g.GroupId == "a:0");
            a0.ParentGroupId = "b:17";
            await rawDb.SaveChangesAsync();
         },
         maxMatches: 1,
         beforeExecution: true);

      var racedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      using var racedStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(racedOptions),
         clock);

      await setupStore.UpsertGroupAsync("tail:1", "Tail 1", "acme");

      var threw = false;

      try
      {
         await racedStore.UpsertGroupAsync("tail:1", "Tail 1", "acme", parentGroupId: "a:17");
      }
      catch (InvalidOperationException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
      var restored = await setupStore.GetGroupAsync("tail:1", "acme");
      await Assert.That(restored).IsNotNull();
      await Assert.That(restored!.ParentGroupId).IsNull();
   }

   [Test]
   public async Task EfCoreRoleStoreIsolatesUnicodeLongSFromAsciiSAndChunksLargeGroupLookups()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      using var roleStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         "LongS",
         clock);

      await roleStore.SetRoleAsync("s", EfProjectPermissionMask.Read, "acme");
      await roleStore.SetRoleAsync("\u017F", EfProjectPermissionMask.Delete, "acme");
      await roleStore.RefreshAsync();

      await Assert.That(roleStore.TryGetRoleMask("s".AsSpan(), out var asciiMask, "acme")).IsTrue();
      await Assert.That(roleStore.TryGetRoleMask("\u017F".AsSpan(), out var longSMask, "acme")).IsTrue();
      await Assert.That(asciiMask).IsEqualTo(EfProjectPermissionMask.Read);
      await Assert.That(longSMask).IsEqualTo(EfProjectPermissionMask.Delete);

      using var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         "ChunkSet",
         clock);

      var manyGroupIds = new string[1100];

      for (var i = 0; i < manyGroupIds.Length; i++)
      {
         manyGroupIds[i] = $"bulk:{i}";
      }

      await memberships.AddMemberToGroupAsync("bulk:1050", "user:many", "acme");
      await memberships.AssignRoleToGroupAsync("bulk:1050", "s", "acme");
      await overrides.SetGroupOverrideAsync("bulk:1050", EfProjectPermissionMask.Write, tenantId: "acme");

      var resolvedOverrides = await overrides.ResolveOverridesAsync("user:many", manyGroupIds, "acme");
      await Assert.That(resolvedOverrides.AdditionalGrants).IsEqualTo(EfProjectPermissionMask.Write);

      for (var i = 0; i < 1050; i++)
      {
         await memberships.AddMemberToGroupAsync(manyGroupIds[i], "user:many", "acme");
      }

      var resolvedMemberships = await memberships.ResolveMembershipsAsync("user:many", "acme");
      await Assert.That(resolvedMemberships.GroupIds.Length).IsEqualTo(1051);
      await Assert.That(resolvedMemberships.RoleNames.Contains("s")).IsTrue();
   }

   [Test]
   public async Task EfCoreStoresRejectUnpairedSurrogatesAndIsolateReplacementCharacterEntities()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      using var roleStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         "Project",
         clock);
      using var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         "Project",
         clock);
      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await overrides.SetSubjectOverrideAsync("\uFFFD", EfProjectPermissionMask.Read, EfProjectPermissionMask.Delete, "acme");
      await memberships.UpsertGroupAsync("\uFFFD", "Alpha Group", "acme", PermissionScope.Project("alpha"));
      await memberships.AddMemberToGroupAsync("\uFFFD", "user:bob", "acme");
      await memberships.AssignRoleToGroupAsync("\uFFFD", "Owner", "acme");
      await roleStore.SetRoleAsync("Admin", EfProjectPermissionMask.Read, "\uFFFD");
      await elevations.GrantElevationAsync("alice", TimeSpan.FromMinutes(1), "acme", "\uFFFD");

      var keyHashThrew = false;

      try
      {
         _ = PermissionEntityKeyHash.ForOverride("Project", "acme", 0, "\uD800", string.Empty);
      }
      catch (ArgumentException)
      {
         keyHashThrew = true;
      }

      var scopeThrew = false;

      try
      {
         _ = PermissionScope.Project("\uD800");
      }
      catch (ArgumentException)
      {
         scopeThrew = true;
      }

      var overrideWriteThrew = false;

      try
      {
         await overrides.SetSubjectOverrideAsync("\uD800", EfProjectPermissionMask.All, EfProjectPermissionMask.Empty, "acme");
      }
      catch (ArgumentException)
      {
         overrideWriteThrew = true;
      }

      var roleWriteThrew = false;

      try
      {
         await roleStore.SetRoleAsync("Admin", EfProjectPermissionMask.All, "\uD800");
      }
      catch (ArgumentException)
      {
         roleWriteThrew = true;
      }

      var elevationWriteThrew = false;

      try
      {
         await elevations.GrantElevationAsync("alice", TimeSpan.FromMinutes(60), "acme", "\uD800");
      }
      catch (ArgumentException)
      {
         elevationWriteThrew = true;
      }

      var deletedBadGroup = await memberships.DeleteGroupAsync("\uD800", "acme");
      var resolvedOverrides = await overrides.ResolveOverridesAsync("\uFFFD", default, "acme");
      var betaMemberships = await memberships.ResolveMembershipsAsync("user:bob", "acme", PermissionScope.Chain(PermissionScope.Project("beta")));
      await roleStore.RefreshAsync();
      var resolvedAdmin = roleStore.ResolveRoles(["Admin"], "\uFFFD");
      var activeElevation = await elevations.GetActiveElevationAsync("alice", "acme", "\uFFFD");

      await Assert.That(keyHashThrew).IsTrue();
      await Assert.That(scopeThrew).IsTrue();
      await Assert.That(PermissionScope.TryParse("project:\uD800".AsSpan(), out _)).IsFalse();
      await Assert.That(overrideWriteThrew).IsTrue();
      await Assert.That(roleWriteThrew).IsTrue();
      await Assert.That(elevationWriteThrew).IsTrue();
      await Assert.That(deletedBadGroup).IsFalse();
      await Assert.That(resolvedOverrides.AdditionalGrants).IsEqualTo(EfProjectPermissionMask.Read);
      await Assert.That(resolvedOverrides.ExplicitDenies).IsEqualTo(EfProjectPermissionMask.Delete);
      await Assert.That(betaMemberships.RoleNames.Length).IsEqualTo(0);
      await Assert.That(resolvedAdmin).IsEqualTo(EfProjectPermissionMask.Read);
      await Assert.That(activeElevation).IsNotNull();
      await Assert.That(activeElevation!.ExpiresAtUtc).IsEqualTo(clock.GetUtcNow().AddMinutes(1));
   }

   [Test]
   public async Task ColdEfCoreRoleStoreCanRepairOrRemoveCorruptedPersistedRoleRows()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));

      await using (var rawDb = db.CreateDbContext())
      {
         rawDb.PermissionRoles.Add(new PermissionRoleEntity
         {
            KeyHash = PermissionEntityKeyHash.ForRole("Project", "tenantA", "CORRUPT"),
            PermissionSet = "Project",
            TenantId = "tenantA",
            RoleName = "Corrupt",
            NormalizedRoleName = "CORRUPT",
            AllowMaskCompact = "m1.AQQA",
            DenyMaskCompact = string.Empty,
            UpdatedAtUtcTicks = clock.GetUtcNow().UtcTicks
         });
         await rawDb.SaveChangesAsync();
      }

      using var coldRepairStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         "Project",
         clock);

      await coldRepairStore.SetRoleAsync("Corrupt", EfProjectPermissionMask.Read, "tenantA");
      await Assert.That(coldRepairStore.ResolveRoles(["Corrupt"], "tenantA")).IsEqualTo(EfProjectPermissionMask.Read);

      await using (var rawDb = db.CreateDbContext())
      {
         var row = await rawDb.PermissionRoles.FirstAsync();
         row.AllowMaskCompact = "m1.AQQA";
         await rawDb.SaveChangesAsync();
      }

      using var coldRemoveStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         "Project",
         clock);

      var removed = await coldRemoveStore.RemoveRoleAsync("Corrupt", "tenantA");
      await Assert.That(removed).IsTrue();
      await Assert.That(coldRemoveStore.ResolveRoles(["Corrupt"], "tenantA")).IsEqualTo(EfProjectPermissionMask.Empty);
   }

   [Test]
   public async Task NonBmpOrdinalIgnoreCaseRolesDoNotResurrectAndRevokeConsistently()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      using var roleStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         "Deseret",
         clock);
      using var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      const string upperDeseret = "\U00010400";
      const string lowerDeseret = "\U00010428";

      await roleStore.SetRoleAsync(upperDeseret, EfProjectPermissionMask.All, "acme");
      await roleStore.SetRoleAsync(lowerDeseret, EfProjectPermissionMask.Read, "acme");

      var removedRole = await roleStore.RemoveRoleAsync(lowerDeseret, "acme");
      await roleStore.RefreshAsync();

      await Assert.That(removedRole).IsTrue();
      await Assert.That(roleStore.ResolveRoles([upperDeseret], "acme")).IsEqualTo(EfProjectPermissionMask.Empty);
      await Assert.That(roleStore.ResolveRoles([lowerDeseret], "acme")).IsEqualTo(EfProjectPermissionMask.Empty);

      await memberships.AssignRoleToSubjectAsync("u1", upperDeseret, "acme");
      var revokedAssignment = await memberships.RevokeRoleFromSubjectAsync("u1", lowerDeseret, "acme");
      var resolved = await memberships.ResolveMembershipsAsync("u1", "acme");

      await Assert.That(revokedAssignment).IsTrue();
      await Assert.That(resolved.RoleNames.Length).IsEqualTo(0);
   }

   [Test]
   public async Task DeleteGroupAndUpsertGroupSucceedUnderRetryingExecutionStrategyAndRejectWhitespaceSetNames()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_retry_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var retryOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .ReplaceService<IExecutionStrategyFactory, RetryingExecutionStrategyFactory>()
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(retryOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var factory = new DelegateDbContextFactory(retryOptions);
      using var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(factory, clock);

      await memberships.UpsertGroupAsync("team:ops", "Ops", "acme");
      await memberships.AddMemberToGroupAsync("team:ops", "user:1", "acme");
      await memberships.AssignRoleToGroupAsync("team:ops", "Admin", "acme");

      var deleted = await memberships.DeleteGroupAsync("team:ops", "acme");
      await Assert.That(deleted).IsTrue();
      await Assert.That(await memberships.GetGroupAsync("team:ops", "acme")).IsNull();

      var roleWhitespaceSetThrew = false;

      try
      {
         _ = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
            factory,
            EfProjectPermissionCatalog.Instance,
            permissionSetName: "   ",
            timeProvider: clock);
      }
      catch (ArgumentException)
      {
         roleWhitespaceSetThrew = true;
      }

      var overrideWhitespaceSetThrew = false;

      try
      {
         _ = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
            factory,
            permissionSetName: "   ",
            timeProvider: clock);
      }
      catch (ArgumentException)
      {
         overrideWhitespaceSetThrew = true;
      }

      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(factory, clock);
      await elevations.GrantElevationAsync("user:many-scopes", TimeSpan.FromMinutes(10), "acme", "sess-1", PermissionScope.Project("p550"));
      var manyScopes = new PermissionScope[600];

      for (var i = 0; i < manyScopes.Length; i++)
      {
         manyScopes[i] = PermissionScope.Project($"p{i}");
      }

      var foundElevation = await elevations.GetActiveElevationAsync("user:many-scopes", "acme", "sess-1", manyScopes);

      await Assert.That(roleWhitespaceSetThrew).IsTrue();
      await Assert.That(overrideWhitespaceSetThrew).IsTrue();
      await Assert.That(foundElevation).IsNotNull();
      await Assert.That(foundElevation!.Scope).IsEqualTo(PermissionScope.Project("p550"));
   }

   [Test]
   public async Task ResolveMembershipsDoesNotFailOpenWhenScopedGroupIsDeletedMidResolution()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_res_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();
      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>().UseSqlite(connectionString).Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      using var plainStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(plainOptions),
         clock);

      await plainStore.UpsertGroupAsync("proj-alpha:admins", "Alpha Admins", "acme", PermissionScope.Project("alpha"));
      await plainStore.AddMemberToGroupAsync("proj-alpha:admins", "user:alice", "acme");
      await plainStore.AssignRoleToGroupAsync("proj-alpha:admins", "Admin", "acme");

      var interceptor = new SqlCommandGateInterceptor(
         static sql => sql.Contains("PermissionGroups", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase),
         async _ =>
         {
            await plainStore.DeleteGroupAsync("proj-alpha:admins", "acme").ConfigureAwait(false);
         },
         maxMatches: 1,
         beforeExecution: true);

      var racedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      using var racedStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(racedOptions),
         clock);

      var resolvedBeta = await racedStore.ResolveMembershipsAsync(
         "user:alice",
         "acme",
         PermissionScope.Chain(PermissionScope.Project("beta")));

      await Assert.That(resolvedBeta.GroupIds.Contains("proj-alpha:admins")).IsFalse();
      await Assert.That(resolvedBeta.RoleNames.Contains("Admin")).IsFalse();
   }

   [Test]
   public async Task ResolveMembershipsDoesNotTraverseDeletedScopedParentGroup()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      var connectionString = $"DataSource=beskar_parent_race_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var plainOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var setupDb = new BeskarPermissionsDbContext(plainOptions))
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var factory = new DelegateDbContextFactory(plainOptions);
      using var plainStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(factory, clock);

      await plainStore.UpsertGroupAsync("parent-alpha", "Alpha Parent", "acme", PermissionScope.Project("alpha"));
      await plainStore.UpsertGroupAsync("child-global", "Child Global", "acme", PermissionScope.Global, parentGroupId: "parent-alpha");
      await plainStore.AddMemberToGroupAsync("child-global", "user:alice", "acme");

      var groupSelectHits = 0;
      var interceptor = new SqlCommandGateInterceptor(
         sql => sql.Contains("PermissionGroups", StringComparison.OrdinalIgnoreCase)
            && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
            && Interlocked.Increment(ref groupSelectHits) == 2,
         async _ =>
         {
            await plainStore.DeleteGroupAsync("parent-alpha", "acme").ConfigureAwait(false);
         },
         maxMatches: 1,
         beforeExecution: true);

      var racedOptions = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .AddInterceptors(interceptor)
         .Options;

      using var racedStore = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         new DelegateDbContextFactory(racedOptions),
         clock);

      var resolvedBeta = await racedStore.ResolveMembershipsAsync(
         "user:alice",
         "acme",
         PermissionScope.Chain(PermissionScope.Project("beta")));

      await Assert.That(resolvedBeta.GroupIds.Contains("child-global")).IsTrue();
      await Assert.That(resolvedBeta.GroupIds.Contains("parent-alpha")).IsFalse();
   }

   [Test]
   public async Task DeleteGroupRemovesImplicitGroupStateBumpsOverrideRevisionAndCleansSeparateOverrideStores()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      var separateOverrides = new InMemorySubjectPermissionOverrideStore<EfProjectPermissionMask>(clock);
      using var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(
         db.Factory,
         clock,
         [separateOverrides]);
      var efOverrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         "Project",
         clock);

      await memberships.AddMemberToGroupAsync("implicit-team", "user:alice", "acme");
      await efOverrides.SetGroupOverrideAsync("implicit-team", EfProjectPermissionMask.Delete, tenantId: "acme");
      await separateOverrides.SetGroupOverrideAsync("implicit-team", EfProjectPermissionMask.Secrets, tenantId: "acme");

      var efRevBefore = efOverrides.Revision;
      var memRevBefore = separateOverrides.Revision;

      var deletedImplicit = await memberships.DeleteGroupAsync("implicit-team", "acme");

      await Assert.That(deletedImplicit).IsTrue();
      await Assert.That(efOverrides.Revision).IsGreaterThan(efRevBefore);
      await Assert.That(separateOverrides.Revision).IsGreaterThan(memRevBefore);

      string[] implicitGroupIds = ["implicit-team"];
      var efAfter = await efOverrides.ResolveOverridesAsync("user:alice", implicitGroupIds, "acme");
      var memAfter = await separateOverrides.ResolveOverridesAsync("user:alice", implicitGroupIds, "acme");

      await Assert.That(efAfter.AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(memAfter.AdditionalGrants.IsEmpty).IsTrue();

      var deletedMissing = await memberships.DeleteGroupAsync("implicit-team", "acme");
      await Assert.That(deletedMissing).IsFalse();
   }

   [Test]
   public async Task UnicodeSixteenNonBmpOrdinalIgnoreCaseRolesDoNotResurrectAndRevokeConsistently()
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      var clock = new EfTestClock(new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero));
      using var roleStore = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(
         db.Factory,
         EfProjectPermissionCatalog.Instance,
         "Garay",
         clock);
      using var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);

      const string upperGaray = "\U00010D50";
      const string lowerGaray = "\U00010D70";

      await roleStore.SetRoleAsync(upperGaray, EfProjectPermissionMask.All, "acme");
      var removedRole = await roleStore.RemoveRoleAsync(lowerGaray, "acme");
      await roleStore.RefreshAsync();

      await Assert.That(removedRole).IsTrue();
      await Assert.That(roleStore.ResolveRoles([upperGaray], "acme")).IsEqualTo(EfProjectPermissionMask.Empty);
      await Assert.That(roleStore.ResolveRoles([lowerGaray], "acme")).IsEqualTo(EfProjectPermissionMask.Empty);

      await memberships.AssignRoleToSubjectAsync("u1", upperGaray, "acme");
      var revokedAssignment = await memberships.RevokeRoleFromSubjectAsync("u1", lowerGaray, "acme");
      var resolved = await memberships.ResolveMembershipsAsync("u1", "acme");

      await Assert.That(revokedAssignment).IsTrue();
      await Assert.That(resolved.RoleNames.Length).IsEqualTo(0);
   }

   private sealed class RetryingExecutionStrategyFactory(ExecutionStrategyDependencies dependencies) : IExecutionStrategyFactory
   {
      public IExecutionStrategy Create()
         => new RetryingSqliteExecutionStrategy(dependencies);
   }

   private sealed class RetryingSqliteExecutionStrategy(ExecutionStrategyDependencies dependencies)
      : ExecutionStrategy(dependencies, maxRetryCount: 2, maxRetryDelay: TimeSpan.FromMilliseconds(50))
   {
      protected override bool ShouldRetryOn(Exception exception)
         => false;
   }

   private sealed class DelegateDbContextFactory(DbContextOptions<BeskarPermissionsDbContext> options) : IDbContextFactory<BeskarPermissionsDbContext>
   {
      public BeskarPermissionsDbContext CreateDbContext()
         => new(options);
   }
}
