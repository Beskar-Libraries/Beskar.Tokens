using System.Globalization;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;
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

public sealed class EfCoreSchemaDiAndConcurrencyComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments(typeof(PermissionRoleEntity), "PermissionRoles")]
   [Arguments(typeof(PermissionGroupEntity), "PermissionGroups")]
   [Arguments(typeof(PermissionGroupMemberEntity), "PermissionGroupMembers")]
   [Arguments(typeof(PermissionRoleAssignmentEntity), "PermissionRoleAssignments")]
   [Arguments(typeof(PermissionOverrideEntity), "PermissionOverrides")]
   [Arguments(typeof(MfaElevationEntity), "MfaElevations")]
   public async Task ModelBuilderConfiguresCanonicalTableNamesAndPrimaryKeysAcrossAllContextStyles(
      Type entityClrType,
      string expectedTableName)
   {
      await using var standalone = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      await using var derived = await SqliteTestDatabase<DerivedPermissionsDbContext>.CreateAsync(static o => new DerivedPermissionsDbContext(o));
      await using var host = await SqliteTestDatabase<HostAppDbContext>.CreateAsync(static o => new HostAppDbContext(o));

      await using var ctx1 = standalone.CreateDbContext();
      await using var ctx2 = derived.CreateDbContext();
      await using var ctx3 = host.CreateDbContext();

      DbContext[] contexts = [ctx1, ctx2, ctx3];

      for (var i = 0; i < contexts.Length; i++)
      {
         var entityType = contexts[i].Model.FindEntityType(entityClrType);
         await Assert.That(entityType).IsNotNull();
         await Assert.That(entityType!.GetTableName()).IsEqualTo(expectedTableName);
         var pk = entityType.FindPrimaryKey()!;
         await Assert.That(pk.Properties.Count).IsEqualTo(1);
         await Assert.That(pk.Properties[0].Name).IsEqualTo("KeyHash");
         await Assert.That(pk.Properties[0].GetMaxLength()).IsEqualTo(64);
      }
   }

   [Test]
   [Arguments(typeof(PermissionRoleEntity), nameof(PermissionRoleEntity.PermissionSet), 128, false)]
   [Arguments(typeof(PermissionRoleEntity), nameof(PermissionRoleEntity.TenantId), 128, false)]
   [Arguments(typeof(PermissionRoleEntity), nameof(PermissionRoleEntity.RoleName), 128, false)]
   [Arguments(typeof(PermissionRoleEntity), nameof(PermissionRoleEntity.NormalizedRoleName), 128, false)]
   [Arguments(typeof(PermissionRoleEntity), nameof(PermissionRoleEntity.AllowMaskCompact), 160, false)]
   [Arguments(typeof(PermissionRoleEntity), nameof(PermissionRoleEntity.DenyMaskCompact), 160, false)]
   [Arguments(typeof(PermissionGroupEntity), nameof(PermissionGroupEntity.TenantId), 128, false)]
   [Arguments(typeof(PermissionGroupEntity), nameof(PermissionGroupEntity.GroupId), 128, false)]
   [Arguments(typeof(PermissionGroupEntity), nameof(PermissionGroupEntity.DisplayName), 256, false)]
   [Arguments(typeof(PermissionGroupEntity), nameof(PermissionGroupEntity.ScopeKey), 128, false)]
   [Arguments(typeof(PermissionGroupEntity), nameof(PermissionGroupEntity.ParentGroupId), 128, true)]
   [Arguments(typeof(PermissionGroupMemberEntity), nameof(PermissionGroupMemberEntity.SubjectId), 128, false)]
   [Arguments(typeof(PermissionRoleAssignmentEntity), nameof(PermissionRoleAssignmentEntity.PrincipalId), 128, false)]
   [Arguments(typeof(PermissionRoleAssignmentEntity), nameof(PermissionRoleAssignmentEntity.RoleName), 128, false)]
   [Arguments(typeof(PermissionOverrideEntity), nameof(PermissionOverrideEntity.PermissionSet), 128, false)]
   [Arguments(typeof(PermissionOverrideEntity), nameof(PermissionOverrideEntity.AllowMaskCompact), 160, false)]
   [Arguments(typeof(PermissionOverrideEntity), nameof(PermissionOverrideEntity.DenyMaskCompact), 160, false)]
   [Arguments(typeof(PermissionOverrideEntity), nameof(PermissionOverrideEntity.Reason), 512, true)]
   [Arguments(typeof(MfaElevationEntity), nameof(MfaElevationEntity.SessionId), 128, false)]
   [Arguments(typeof(MfaElevationEntity), nameof(MfaElevationEntity.Method), 64, true)]
   public async Task EntityConfigurationsEnforceExpectedMaxLengthsAndNullability(
      Type entityClrType,
      string propertyName,
      int expectedMaxLength,
      bool expectedNullable)
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      await using var ctx = db.CreateDbContext();

      var prop = ctx.Model.FindEntityType(entityClrType)!.FindProperty(propertyName);
      await Assert.That(prop).IsNotNull();
      await Assert.That(prop!.GetMaxLength()).IsEqualTo(expectedMaxLength);
      await Assert.That(prop.IsNullable).IsEqualTo(expectedNullable);
   }

   [Test]
   public async Task DiRegistrationWiresAllInterfacesAndSupportsDefaultFullNamePermissionSets()
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddSingleton(db.Factory);
      services.AddBeskarPermissionSetEntityFrameworkCore<EfProjectPermissionMask, EfProjectPermissionCatalog, BeskarPermissionsDbContext>();
      services.AddBeskarPermissionSetEntityFrameworkCore<EfOrgPermissionMask, EfOrgPermissionCatalog, BeskarPermissionsDbContext>();
      services.AddBeskarPermissionSetEntityFrameworkCore<EfScale512PermissionMask, EfScale512PermissionCatalog, BeskarPermissionsDbContext>();

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var projRoles = provider.GetRequiredService<EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>>();
      var orgRoles = provider.GetRequiredService<EfCoreRolePermissionStore<EfOrgPermissionMask, BeskarPermissionsDbContext>>();
      var scaleRoles = provider.GetRequiredService<EfCoreRolePermissionStore<EfScale512PermissionMask, BeskarPermissionsDbContext>>();
      var projOverrides = provider.GetRequiredService<EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>>();

      await Assert.That(projRoles.PermissionSetName).IsEqualTo(typeof(EfProjectPermissionMask).FullName);
      await Assert.That(orgRoles.PermissionSetName).IsEqualTo(typeof(EfOrgPermissionMask).FullName);
      await Assert.That(scaleRoles.PermissionSetName).IsEqualTo(typeof(EfScale512PermissionMask).FullName);
      await Assert.That(projOverrides.PermissionSetName).IsEqualTo(typeof(EfProjectPermissionMask).FullName);

      await Assert.That(ReferenceEquals(projRoles, provider.GetRequiredService<IRolePermissionStore<EfProjectPermissionMask>>())).IsTrue();
      await Assert.That(ReferenceEquals(projOverrides, provider.GetRequiredService<ISubjectPermissionOverrideStore<EfProjectPermissionMask>>())).IsTrue();
      await Assert.That(provider.GetRequiredService<IPermissionMembershipStore>()).IsNotNull();
      await Assert.That(provider.GetRequiredService<IMfaElevationStore>()).IsNotNull();
   }

   [Test]
   public async Task ConcurrentUpsertsAndRefreshesAcrossRoleOverrideAndMembershipStoresSucceedCleanly()
   {
      var clock = new EfTestClock(BaseTime);
      var connectionString = $"DataSource=beskar_concurrent_ef_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
      await using var anchor = new SqliteConnection(connectionString);
      await anchor.OpenAsync();

      var options = new DbContextOptionsBuilder<BeskarPermissionsDbContext>()
         .UseSqlite(connectionString)
         .Options;

      await using (var init = new BeskarPermissionsDbContext(options))
      {
         await init.Database.EnsureCreatedAsync();
      }

      var factory = new SimpleEfFactory(options);
      var roles = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(factory, EfProjectPermissionCatalog.Instance, "Project", clock);
      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(factory, "Project", clock);

      var tasks = new List<Task>();

      for (var i = 0; i < 6; i++)
      {
         var idx = i;
         tasks.Add(Task.Run(async () =>
         {
            await roles.SetRoleAsync(string.Create(CultureInfo.InvariantCulture, $"Role{idx}"), EfProjectPermissionMask.Deploy, "acme");
            await roles.RefreshAsync();
            await memberships.UpsertGroupAsync(string.Create(CultureInfo.InvariantCulture, $"g:{idx}"), string.Create(CultureInfo.InvariantCulture, $"Group {idx}"), "acme");
            await memberships.AddMemberToGroupAsync(string.Create(CultureInfo.InvariantCulture, $"g:{idx}"), "u:shared", "acme");
            await overrides.SetSubjectOverrideAsync(string.Create(CultureInfo.InvariantCulture, $"u:{idx}"), EfProjectPermissionMask.Secrets, tenantId: "acme");
         }));
      }

      await Task.WhenAll(tasks);

      var resolved = await memberships.ResolveMembershipsAsync("u:shared", "acme");
      await Assert.That(resolved.GroupIds.Length).IsEqualTo(6);

      for (var i = 0; i < 6; i++)
      {
         var roleMask = roles.ResolveRoles([string.Create(CultureInfo.InvariantCulture, $"Role{i}")], "acme");
         await Assert.That(roleMask.HasAll(EfProjectPermissionMask.Deploy)).IsTrue();
      }
   }

   [Test]
   public async Task GlobalTenantNullAndEmptyStringMapToSameCanonicalRowAcrossAllStores()
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var roles = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);
      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await roles.SetRoleAsync("GlobalRole", EfProjectPermissionMask.Deploy, tenantId: null);
      await memberships.UpsertGroupAsync("g:global", "Global", tenantId: null);
      await overrides.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Secrets, tenantId: null);
      await elevations.GrantElevationAsync("u1", TimeSpan.FromMinutes(10), tenantId: null, sessionId: "s1");

      await Assert.That(roles.ResolveRoles(["GlobalRole"], tenantId: string.Empty).HasAll(EfProjectPermissionMask.Deploy)).IsTrue();
      await Assert.That((await memberships.GetGroupAsync("g:global", tenantId: string.Empty))!.TenantId).IsNull();
      await Assert.That((await overrides.ResolveOverridesAsync("u1", ReadOnlyMemory<string>.Empty, tenantId: string.Empty)).AdditionalGrants.HasAll(EfProjectPermissionMask.Secrets)).IsTrue();
      await Assert.That((await elevations.GetActiveElevationAsync("u1", tenantId: string.Empty, sessionId: "s1"))!.TenantId).IsNull();
   }

   [Test]
   [Arguments(typeof(PermissionRoleEntity), "PermissionSet,TenantId")]
   [Arguments(typeof(PermissionGroupEntity), "TenantId,ScopeKey")]
   [Arguments(typeof(PermissionGroupEntity), "TenantId,ParentGroupId")]
   [Arguments(typeof(PermissionGroupMemberEntity), "TenantId,SubjectId")]
   [Arguments(typeof(PermissionGroupMemberEntity), "TenantId,GroupId")]
   [Arguments(typeof(PermissionRoleAssignmentEntity), "TenantId,PrincipalKind,PrincipalId,ScopeKey")]
   [Arguments(typeof(PermissionOverrideEntity), "PermissionSet,TenantId,PrincipalKind,PrincipalId")]
   [Arguments(typeof(PermissionOverrideEntity), "TenantId,PrincipalKind,PrincipalId")]
   [Arguments(typeof(MfaElevationEntity), "TenantId,SubjectId,ExpiresAtUtcTicks")]
   [Arguments(typeof(MfaElevationEntity), "ExpiresAtUtcTicks")]
   public async Task EntityConfigurationsDeclareAllExpectedQueryIndexes(Type entityClrType, string expectedColumnsCsv)
   {
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));
      await using var ctx = db.CreateDbContext();

      var entityType = ctx.Model.FindEntityType(entityClrType)!;
      var indexSignatures = entityType.GetIndexes()
         .Select(static idx => string.Join(',', idx.Properties.Select(static p => p.Name)))
         .ToHashSet(StringComparer.Ordinal);

      await Assert.That(indexSignatures.Contains(expectedColumnsCsv)).IsTrue();
   }

   [Test]
   [Arguments("tenant-a", "tenant-b")]
   [Arguments("TenantA", "tenanta")]
   [Arguments("acme", "")]
   [Arguments("org-1", "org-2")]
   public async Task AllFourEfCoreStoresIsolateDistinctTenantsStrictly(string tenantA, string tenantB)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var roles = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);
      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await roles.SetRoleAsync("IsolatedRole", EfProjectPermissionMask.Delete, tenantA);
      await memberships.UpsertGroupAsync("g:iso", "Isolated", tenantA);
      await memberships.AddMemberToGroupAsync("g:iso", "u1", tenantA);
      await memberships.AssignRoleToGroupAsync("g:iso", "IsolatedRole", tenantA);
      await overrides.SetSubjectOverrideAsync("u1", EfProjectPermissionMask.Secrets, tenantId: tenantA);
      await elevations.GrantElevationAsync("u1", TimeSpan.FromMinutes(10), tenantId: tenantA, sessionId: "s1");

      await Assert.That(roles.ResolveRoles(["IsolatedRole"], tenantA).HasAll(EfProjectPermissionMask.Delete)).IsTrue();
      await Assert.That(roles.ResolveRoles(["IsolatedRole"], tenantB).IsEmpty).IsTrue();

      var memA = await memberships.ResolveMembershipsAsync("u1", tenantA);
      var memB = await memberships.ResolveMembershipsAsync("u1", tenantB);
      await Assert.That(memA.GroupIds.Length).IsEqualTo(1);
      await Assert.That(memB.GroupIds.Length).IsEqualTo(0);

      var ovA = await overrides.ResolveOverridesAsync("u1", ReadOnlyMemory<string>.Empty, tenantA);
      var ovB = await overrides.ResolveOverridesAsync("u1", ReadOnlyMemory<string>.Empty, tenantB);
      await Assert.That(ovA.AdditionalGrants.HasAll(EfProjectPermissionMask.Secrets)).IsTrue();
      await Assert.That(ovB.AdditionalGrants.IsEmpty).IsTrue();

      await Assert.That(await elevations.GetActiveElevationAsync("u1", tenantA, "s1")).IsNotNull();
      await Assert.That(await elevations.GetActiveElevationAsync("u1", tenantB, "s1")).IsNull();
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   public async Task EfCoreStoresReturnEmptyOrFalseForBlankLookupSubjectsAndGroupIds(string blankId)
   {
      var clock = new EfTestClock(BaseTime);
      await using var db = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var roles = new EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, EfProjectPermissionCatalog.Instance, "Project", clock);
      var memberships = new EfCorePermissionMembershipStore<BeskarPermissionsDbContext>(db.Factory, clock);
      var overrides = new EfCoreSubjectPermissionOverrideStore<EfProjectPermissionMask, BeskarPermissionsDbContext>(db.Factory, "Project", clock);
      var elevations = new EfCoreMfaElevationStore<BeskarPermissionsDbContext>(db.Factory, clock);

      await Assert.That(roles.RemoveRole(blankId, "acme")).IsFalse();
      await Assert.That(await roles.RemoveRoleAsync(blankId, "acme")).IsFalse();
      await Assert.That(await memberships.DeleteGroupAsync(blankId, "acme")).IsFalse();
      await Assert.That(await memberships.GetGroupAsync(blankId, "acme")).IsNull();
      await Assert.That((await memberships.ListGroupMembersAsync(blankId, "acme")).Count).IsEqualTo(0);
      await Assert.That(await memberships.RemoveMemberFromGroupAsync(blankId, "u1", "acme")).IsFalse();
      await Assert.That(await memberships.RevokeRoleFromSubjectAsync(blankId, "Viewer", "acme")).IsFalse();
      await Assert.That((await memberships.ResolveMembershipsAsync(blankId, "acme")).GroupIds.Length).IsEqualTo(0);
      await Assert.That(await overrides.RemoveSubjectOverrideAsync(blankId, "acme")).IsFalse();
      await Assert.That((await overrides.ResolveOverridesAsync(blankId, ReadOnlyMemory<string>.Empty, "acme")).AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(await elevations.GetActiveElevationAsync(blankId, "acme")).IsNull();
      await Assert.That(await elevations.RevokeElevationAsync(blankId, "acme")).IsFalse();
   }

   private sealed class SimpleEfFactory(DbContextOptions<BeskarPermissionsDbContext> options) : IDbContextFactory<BeskarPermissionsDbContext>
   {
      public BeskarPermissionsDbContext CreateDbContext()
         => new(options);
   }
}
