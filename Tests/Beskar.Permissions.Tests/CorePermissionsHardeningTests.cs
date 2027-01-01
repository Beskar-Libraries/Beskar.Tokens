using System.Globalization;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.DependencyInjection;
using Beskar.Permissions.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class CorePermissionsHardeningTests
{
   [Test]
   public async Task RevokingLastRoleDoesNotEscalateToTokenScopeCeiling()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships);

      await memberships.AssignRoleToSubjectAsync("user:alice", "Viewer", "acme");

      var beforeRevoke = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TokenScopes = ["proj:read", "proj:write", "proj:delete"],
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      await Assert.That(beforeRevoke.IsAllowed).IsFalse();

      await memberships.RevokeRoleFromSubjectAsync("user:alice", "Viewer", "acme");

      var afterRevoke = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TokenScopes = ["proj:read", "proj:write", "proj:delete"],
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      var unknownTokenRole = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:bob",
         TenantId = "acme",
         TokenRoles = ["RevokedRole"],
         TokenScopes = ["*"],
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      await Assert.That(afterRevoke.IsAllowed).IsFalse();
      await Assert.That(afterRevoke.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
      await Assert.That(unknownTokenRole.IsAllowed).IsFalse();
      await Assert.That(unknownTokenRole.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
   }

   [Test]
   public async Task ExplicitDenyBlocksImpliedPermissionsFromSoleDeniedGrant()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var effective = engine.ComputeEffectiveMask(
         grantedMask: SmallAppPermissionMask.OrdersDelete,
         explicitDenyMask: SmallAppPermissionMask.OrdersDelete,
         expandImplications: true);

      await Assert.That(effective).IsEqualTo(SmallAppPermissionMask.Empty);

      var writeReq = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         GrantedMask = SmallAppPermissionMask.OrdersDelete,
         ExplicitDenyMask = SmallAppPermissionMask.OrdersDelete,
         RequiredMask = SmallAppPermissionMask.OrdersWrite,
         ExpandImplications = true
      };

      var readReq = writeReq with { RequiredMask = SmallAppPermissionMask.OrdersRead };

      var writeRes = engine.Evaluate(in writeReq);
      var readRes = engine.Evaluate(in readReq);

      await Assert.That(writeRes.IsAllowed).IsFalse();
      await Assert.That(writeRes.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
      await Assert.That(writeRes.DeniedByExplicitDenyMask).IsEqualTo(SmallAppPermissionMask.OrdersWrite);

      await Assert.That(readRes.IsAllowed).IsFalse();
      await Assert.That(readRes.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
      await Assert.That(readRes.DeniedByExplicitDenyMask).IsEqualTo(SmallAppPermissionMask.OrdersRead);
   }

   [Test]
   public async Task EmptyRequiredMaskFailsClosedUnderAllAndAnyAndHasAnyReturnsFalseForEmpty()
   {
      await Assert.That(PermissionMask128.AllBits.HasAny(PermissionMask128.Empty)).IsFalse();
      await Assert.That(PermissionMask256.AllBits.HasAny(PermissionMask256.Empty)).IsFalse();
      await Assert.That(PermissionMask512.AllBits.HasAny(PermissionMask512.Empty)).IsFalse();
      await Assert.That(SmallAppPermissionMask.All.HasAny(SmallAppPermissionMask.Empty)).IsFalse();

      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var allEmptyReq = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         GrantedMask = SmallAppPermissionMask.All,
         RequiredMask = SmallAppPermissionMask.Empty,
         Mode = PermissionCheckMode.All
      };

      var anyEmptyReq = allEmptyReq with { Mode = PermissionCheckMode.Any };
      var deniedCallerAllReq = allEmptyReq with
      {
         GrantedMask = SmallAppPermissionMask.Empty,
         ExplicitDenyMask = SmallAppPermissionMask.All
      };
      var deniedCallerAnyReq = deniedCallerAllReq with { Mode = PermissionCheckMode.Any };

      var allRes = engine.Evaluate(in allEmptyReq);
      var anyRes = engine.Evaluate(in anyEmptyReq);
      var deniedAllRes = engine.Evaluate(in deniedCallerAllReq);
      var deniedAnyRes = engine.Evaluate(in deniedCallerAnyReq);

      await Assert.That(allRes.IsAllowed).IsFalse();
      await Assert.That(allRes.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
      await Assert.That(anyRes.IsAllowed).IsFalse();
      await Assert.That(anyRes.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
      await Assert.That(deniedAllRes.IsAllowed).IsFalse();
      await Assert.That(deniedAllRes.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
      await Assert.That(deniedAnyRes.IsAllowed).IsFalse();
      await Assert.That(deniedAnyRes.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
   }

   [Test]
   public async Task RoleAssignmentRevocationReplacementAndTrimmingAreConsistentAndCaseInsensitive()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var sharedCatalog = new SharedRoleCatalog();

      await memberships.AssignRoleToSubjectAsync("user:1", "Admin", "acme");
      var revokedLower = await memberships.RevokeRoleFromSubjectAsync("user:1", "admin", "acme");
      var afterRevoke = await memberships.ResolveMembershipsAsync("user:1", "acme");

      await Assert.That(revokedLower).IsTrue();
      await Assert.That(afterRevoke.RoleNames.Length).IsEqualTo(0);

      await memberships.AssignRoleToSubjectAsync("user:2", "Admin", "acme");
      await memberships.AssignRoleToSubjectAsync("user:2", "admin", "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(5));
      clock.Advance(TimeSpan.FromMinutes(5));

      var afterReplacedExpiry = await memberships.ResolveMembershipsAsync("user:2", "acme");
      await Assert.That(afterReplacedExpiry.RoleNames.Length).IsEqualTo(0);

      await memberships.AssignRoleToSubjectAsync("user:3", "  Viewer  ", "acme");
      var revokedTrimmed = await memberships.RevokeRoleFromSubjectAsync("user:3", "viewer", "acme");
      await Assert.That(revokedTrimmed).IsTrue();

      sharedCatalog.Bind(roleStore, "  CustomRole  ", DomainProjectPermissionMask.Read, "acme");
      await Assert.That(sharedCatalog.ContainsRole("  customrole  ")).IsTrue();
      await Assert.That(roleStore.TryGetRoleMask("  CUSTOMROLE  ".AsSpan(), out var customMask, "acme")).IsTrue();
      await Assert.That(customMask).IsEqualTo(DomainProjectPermissionMask.Read);
      await Assert.That(roleStore.RemoveRole("  customrole  ", "acme")).IsTrue();

      var whitespaceGroupTenantThrew = false;

      try
      {
         await memberships.UpsertGroupAsync("g1", "Group 1", tenantId: "   ");
      }
      catch (ArgumentException)
      {
         whitespaceGroupTenantThrew = true;
      }

      var whitespaceRoleTenantThrew = false;

      try
      {
         roleStore.SetRole("Custom", DomainProjectPermissionMask.Read, tenantId: "   ");
      }
      catch (ArgumentException)
      {
         whitespaceRoleTenantThrew = true;
      }

      var whitespaceOverrideTenantThrew = false;

      try
      {
         await overrides.SetSubjectOverrideAsync("user:1", DomainProjectPermissionMask.Read, tenantId: "   ");
      }
      catch (ArgumentException)
      {
         whitespaceOverrideTenantThrew = true;
      }

      await Assert.That(whitespaceGroupTenantThrew).IsTrue();
      await Assert.That(whitespaceRoleTenantThrew).IsTrue();
      await Assert.That(whitespaceOverrideTenantThrew).IsTrue();
   }

   [Test]
   public async Task TopDownAndReparentGroupHierarchyRespectsMaxDepthLimit()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);

      var topDownThrew = false;

      try
      {
         for (var i = 34; i >= 1; i--)
         {
            await memberships.UpsertGroupAsync(
               string.Create(CultureInfo.InvariantCulture, $"top:{i}"),
               string.Create(CultureInfo.InvariantCulture, $"Top {i}"),
               "acme",
               parentGroupId: string.Create(CultureInfo.InvariantCulture, $"top:{i - 1}"));
         }

         await memberships.UpsertGroupAsync("top:0", "Top 0", "acme");
      }
      catch (InvalidOperationException)
      {
         topDownThrew = true;
      }

      await Assert.That(topDownThrew).IsTrue();

      var splitStore = new InMemoryPermissionMembershipStore(clock);

      await splitStore.UpsertGroupAsync("a:0", "A0", "acme");

      for (var i = 1; i <= 17; i++)
      {
         await splitStore.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"a:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"A{i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"a:{i - 1}"));
      }

      await splitStore.UpsertGroupAsync("b:0", "B0", "acme");

      for (var i = 1; i <= 17; i++)
      {
         await splitStore.UpsertGroupAsync(
            string.Create(CultureInfo.InvariantCulture, $"b:{i}"),
            string.Create(CultureInfo.InvariantCulture, $"B{i}"),
            "acme",
            parentGroupId: string.Create(CultureInfo.InvariantCulture, $"b:{i - 1}"));
      }

      var reparentThrew = false;

      try
      {
         await splitStore.UpsertGroupAsync("b:0", "B0", "acme", parentGroupId: "a:17");
      }
      catch (InvalidOperationException)
      {
         reparentThrew = true;
      }

      await Assert.That(reparentThrew).IsTrue();
   }

   [Test]
   public async Task MfaElevationStoreRejectsWhitespaceSessionIdHonorsCancellationAndIsolatesTenantsUnderFlooding()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var store = new InMemoryMfaElevationStore(clock, maxEntries: 64);

      var grantWhitespaceThrew = false;

      try
      {
         await store.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(15), tenantId: "acme", sessionId: "   ");
      }
      catch (ArgumentException)
      {
         grantWhitespaceThrew = true;
      }

      await store.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(15), tenantId: "acme", sessionId: "sess-real");

      var getWhitespaceThrew = false;

      try
      {
         await store.GetActiveElevationAsync("user:alice", tenantId: "acme", sessionId: "   ");
      }
      catch (ArgumentException)
      {
         getWhitespaceThrew = true;
      }

      var revokeWhitespaceThrew = false;

      try
      {
         await store.RevokeElevationAsync("user:alice", tenantId: "acme", sessionId: "   ");
      }
      catch (ArgumentException)
      {
         revokeWhitespaceThrew = true;
      }

      await Assert.That(grantWhitespaceThrew).IsTrue();
      await Assert.That(getWhitespaceThrew).IsTrue();
      await Assert.That(revokeWhitespaceThrew).IsTrue();
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-real")).IsNotNull();

      using var cts = new CancellationTokenSource();
      cts.Cancel();

      var canceledGrantThrew = false;

      try
      {
         await store.GrantElevationAsync("user:c", TimeSpan.FromMinutes(5), ct: cts.Token);
      }
      catch (OperationCanceledException)
      {
         canceledGrantThrew = true;
      }

      var canceledGetThrew = false;

      try
      {
         await store.GetActiveElevationAsync("user:alice", "acme", "sess-real", ct: cts.Token);
      }
      catch (OperationCanceledException)
      {
         canceledGetThrew = true;
      }

      var canceledRevokeThrew = false;

      try
      {
         await store.RevokeElevationAsync("user:alice", "acme", "sess-real", ct: cts.Token);
      }
      catch (OperationCanceledException)
      {
         canceledRevokeThrew = true;
      }

      await Assert.That(canceledGrantThrew).IsTrue();
      await Assert.That(canceledGetThrew).IsTrue();
      await Assert.That(canceledRevokeThrew).IsTrue();

      var floodedStore = new InMemoryMfaElevationStore(clock, maxEntries: 64);
      await floodedStore.GrantElevationAsync("user:victim", TimeSpan.FromMinutes(5), tenantId: "tenant-victim", sessionId: "sess-v");

      for (var i = 0; i < 120; i++)
      {
         await floodedStore.GrantElevationAsync(
            string.Create(CultureInfo.InvariantCulture, $"user:flood-{i}"),
            TimeSpan.FromMinutes(60),
            tenantId: "tenant-attacker",
            sessionId: "sess-a");
      }

      var victimElevation = await floodedStore.GetActiveElevationAsync("user:victim", "tenant-victim", "sess-v");
      await Assert.That(victimElevation).IsNotNull();
   }

   [Test]
   public async Task ScopedEvaluatorShortCircuitsTenantMismatchBeforeStoreQueries()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var countingMemberships = new CountingMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, countingMemberships);

      await countingMemberships.AssignRoleToSubjectAsync("user:alice", "Owner", "tenant-a");

      var mismatch = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "tenant-a",
         TargetTenantId = "tenant-b",
         RequiredMask = DomainProjectPermissionMask.Read
      });

      await Assert.That(mismatch.IsAllowed).IsFalse();
      await Assert.That(mismatch.DenyReason).IsEqualTo(PermissionDenyReason.TenantMismatch);
      await Assert.That(countingMemberships.ResolveMembershipsCalls).IsEqualTo(0);
   }

   [Test]
   public async Task ExplicitTreatTokenScopesAsGrantsOptInPerTenantElevationCapAndOpportunisticPruningWork()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides);

      var scopeOnlyAllowed = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "svc:worker",
         TenantId = "acme",
         TokenScopes = ["proj:read"],
         TreatTokenScopesAsGrants = true,
         RequiredMask = DomainProjectPermissionMask.Read
      });

      var scopeOnlyOutside = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "svc:worker",
         TenantId = "acme",
         TokenScopes = ["proj:read"],
         TreatTokenScopesAsGrants = true,
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      var withTokenRolesBlocked = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "svc:worker",
         TenantId = "acme",
         TokenRoles = ["RevokedRole"],
         TokenScopes = ["proj:delete"],
         TreatTokenScopesAsGrants = true,
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      var withoutAttenuationBlocked = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "svc:worker",
         TenantId = "acme",
         TokenScopes = ["proj:delete"],
         AttenuateByTokenScopes = false,
         TreatTokenScopesAsGrants = true,
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      await Assert.That(scopeOnlyAllowed.IsAllowed).IsTrue();
      await Assert.That(scopeOnlyOutside.IsAllowed).IsFalse();
      await Assert.That(withTokenRolesBlocked.IsAllowed).IsFalse();
      await Assert.That(withoutAttenuationBlocked.IsAllowed).IsFalse();

      var cappedStore = new InMemoryMfaElevationStore(clock, maxEntries: 128, maxEntriesPerTenant: 2);
      await cappedStore.GrantElevationAsync("u:a1", TimeSpan.FromMinutes(5), tenantId: "tenant-a");
      await cappedStore.GrantElevationAsync("u:a2", TimeSpan.FromMinutes(10), tenantId: "tenant-a");
      await cappedStore.GrantElevationAsync("u:b1", TimeSpan.FromMinutes(2), tenantId: "tenant-b");
      await cappedStore.GrantElevationAsync("u:a3", TimeSpan.FromMinutes(20), tenantId: "tenant-a");

      await Assert.That(await cappedStore.GetActiveElevationAsync("u:a1", "tenant-a")).IsNull();
      await Assert.That(await cappedStore.GetActiveElevationAsync("u:a2", "tenant-a")).IsNotNull();
      await Assert.That(await cappedStore.GetActiveElevationAsync("u:a3", "tenant-a")).IsNotNull();
      await Assert.That(await cappedStore.GetActiveElevationAsync("u:b1", "tenant-b")).IsNotNull();

      for (var i = 0; i < 80; i++)
      {
         var subj = string.Create(CultureInfo.InvariantCulture, $"jit:user-{i}");
         await memberships.AddMemberToGroupAsync("team:temp", subj, "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(5));
         await memberships.AssignRoleToSubjectAsync(subj, "Viewer", "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(5));
         await overrides.SetSubjectOverrideAsync(subj, DomainProjectPermissionMask.Read, tenantId: "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(5));
      }

      clock.Advance(TimeSpan.FromMinutes(6));

      await memberships.AddMemberToGroupAsync("team:temp", "jit:active", "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(10));
      await memberships.AssignRoleToSubjectAsync("jit:active", "Maintainer", "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(10));
      await overrides.SetSubjectOverrideAsync("jit:active", DomainProjectPermissionMask.Delete, tenantId: "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(10));

      var activeResolved = await memberships.ResolveMembershipsAsync("jit:active", "acme");
      var activeOverrides = await overrides.ResolveOverridesAsync("jit:active", ReadOnlyMemory<string>.Empty, "acme");
      var expiredMembers = await memberships.ListGroupMembersAsync("team:temp", "acme");

      await Assert.That(activeResolved.RoleNames.Contains("Maintainer")).IsTrue();
      await Assert.That(activeOverrides.AdditionalGrants).IsEqualTo(DomainProjectPermissionMask.Delete);
      await Assert.That(expiredMembers.Count).IsEqualTo(1);
      await Assert.That(expiredMembers[0]).IsEqualTo("jit:active");
   }

   [Test]
   public async Task EmptyRequiredMaskFailsClosedUnderNoneMode()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var noneEmptyReq = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         GrantedMask = SmallAppPermissionMask.OrdersRead,
         RequiredMask = SmallAppPermissionMask.Empty,
         Mode = PermissionCheckMode.None
      };

      var result = engine.Evaluate(in noneEmptyReq);

      await Assert.That(result.IsAllowed).IsFalse();
      await Assert.That(result.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
   }

   [Test]
   public async Task MfaElevationGrantExpirationAndBindingInvariantsAreEnforcedByEvaluatorAndEngine()
   {
      var now = new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new PermissionsTestClock(now);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var elevationStore = new FixedMfaElevationStore(null);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(
         engine,
         roleStore,
         elevationStore: elevationStore);

      var baseReq = new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         SessionId = "sess-a",
         ScopeHierarchy = [PermissionScope.Global, PermissionScope.Project("alpha")],
         DirectGrants = DomainProjectPermissionMask.Delete,
         RequiredMask = DomainProjectPermissionMask.Delete,
         RequireMfa = true
      };

      elevationStore.Grant = new MfaElevationGrant(
         SubjectId: "user:alice",
         TenantId: "acme",
         SessionId: "sess-a",
         Scope: PermissionScope.Project("alpha"),
         VerifiedAtUtc: now.AddMinutes(-5),
         ExpiresAtUtc: now.AddSeconds(-1));

      var expiredGrantRes = await evaluator.EvaluateAsync(baseReq);
      await Assert.That(expiredGrantRes.IsAllowed).IsFalse();

      elevationStore.Grant = new MfaElevationGrant(
         SubjectId: "user:bob",
         TenantId: "acme",
         SessionId: "sess-a",
         Scope: PermissionScope.Global,
         VerifiedAtUtc: now.AddMinutes(-1),
         ExpiresAtUtc: now.AddMinutes(10));

      var wrongSubjectRes = await evaluator.EvaluateAsync(baseReq);
      await Assert.That(wrongSubjectRes.IsAllowed).IsFalse();

      elevationStore.Grant = new MfaElevationGrant(
         SubjectId: "user:alice",
         TenantId: "other-tenant",
         SessionId: "sess-a",
         Scope: PermissionScope.Global,
         VerifiedAtUtc: now.AddMinutes(-1),
         ExpiresAtUtc: now.AddMinutes(10));

      var wrongTenantRes = await evaluator.EvaluateAsync(baseReq);
      await Assert.That(wrongTenantRes.IsAllowed).IsFalse();

      elevationStore.Grant = new MfaElevationGrant(
         SubjectId: "user:alice",
         TenantId: "acme",
         SessionId: "sess-b",
         Scope: PermissionScope.Global,
         VerifiedAtUtc: now.AddMinutes(-1),
         ExpiresAtUtc: now.AddMinutes(10));

      var wrongSessionRes = await evaluator.EvaluateAsync(baseReq);
      await Assert.That(wrongSessionRes.IsAllowed).IsFalse();

      elevationStore.Grant = new MfaElevationGrant(
         SubjectId: "user:alice",
         TenantId: "acme",
         SessionId: "sess-a",
         Scope: PermissionScope.Project("beta"),
         VerifiedAtUtc: now.AddMinutes(-1),
         ExpiresAtUtc: now.AddMinutes(10));

      var wrongScopeRes = await evaluator.EvaluateAsync(baseReq);
      await Assert.That(wrongScopeRes.IsAllowed).IsFalse();

      elevationStore.Grant = new MfaElevationGrant(
         SubjectId: "user:alice",
         TenantId: "acme",
         SessionId: "sess-a",
         Scope: PermissionScope.Project("alpha"),
         VerifiedAtUtc: now.AddMinutes(-1),
         ExpiresAtUtc: now.AddMinutes(10));

      var validGrantRes = await evaluator.EvaluateAsync(baseReq);
      await Assert.That(validGrantRes.IsAllowed).IsTrue();

      var expiredEngineReq = new PermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         GrantedMask = DomainProjectPermissionMask.Delete,
         RequiredMask = DomainProjectPermissionMask.Delete,
         RequireMfa = true,
         MfaVerifiedAtUtc = now.AddMinutes(-2),
         MfaElevationExpiresAtUtc = now
      };

      var expiredEngineRes = engine.Evaluate(in expiredEngineReq);
      await Assert.That(expiredEngineRes.IsAllowed).IsFalse();
      await Assert.That(expiredEngineRes.DenyReason).IsEqualTo(PermissionDenyReason.MfaExpired);
   }

   [Test]
   public async Task ThrowingPermissionConditionFailsClosedAndEmitsAuditEvent()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var observer = new CapturingPermissionAuditObserver();
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(
         SmallAppPermissionCatalog.Instance,
         clock,
         observer);

      var req = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         GrantedMask = SmallAppPermissionMask.OrdersWrite,
         RequiredMask = SmallAppPermissionMask.OrdersWrite,
         Resource = "order:42",
         Action = "update"
      };

      var result = engine.EvaluateWithCondition(in req, "order:42", new ThrowingPermissionCondition());

      await Assert.That(result.IsAllowed).IsFalse();
      await Assert.That(result.DenyReason).IsEqualTo(PermissionDenyReason.ConditionFailed);
      await Assert.That(observer.Events.Count).IsEqualTo(1);
      await Assert.That(observer.Events[0].IsAllowed).IsFalse();
      await Assert.That(observer.Events[0].DenyReason).IsEqualTo(PermissionDenyReason.ConditionFailed);
   }

   [Test]
   public async Task InMemoryMfaElevationStorePrunesSaturatedTenantWithoutEvictingHealthyTenants()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var store = new InMemoryMfaElevationStore(clock, maxEntries: 128, maxEntriesPerTenant: 2);

      await store.GrantElevationAsync("u:healthy", TimeSpan.FromMinutes(30), tenantId: "tenant-healthy");
      await store.GrantElevationAsync("u:hot-1", TimeSpan.FromMinutes(2), tenantId: "tenant-hot");
      await store.GrantElevationAsync("u:hot-2", TimeSpan.FromMinutes(2), tenantId: "tenant-hot");

      clock.Advance(TimeSpan.FromMinutes(3));

      await store.GrantElevationAsync("u:hot-3", TimeSpan.FromMinutes(10), tenantId: "tenant-hot");
      await store.GrantElevationAsync("u:hot-4", TimeSpan.FromMinutes(10), tenantId: "tenant-hot");

      await Assert.That(await store.GetActiveElevationAsync("u:healthy", "tenant-healthy")).IsNotNull();
      await Assert.That(await store.GetActiveElevationAsync("u:hot-1", "tenant-hot")).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("u:hot-3", "tenant-hot")).IsNotNull();
      await Assert.That(await store.GetActiveElevationAsync("u:hot-4", "tenant-hot")).IsNotNull();
   }

   [Test]
   public async Task ResolveRolesAppliesExplicitDeniesAcrossCombinedRolesAndGeneratedMasksRejectUndefinedBits()
   {
      var roleStore = new InMemoryRolePermissionStore<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance);
      roleStore.SetRole(
         "NoDeleteRestriction",
         SmallAppPermissionMask.OrdersRead,
         tenantId: "tenant-a",
         explicitDenyMask: SmallAppPermissionMask.OrdersDelete);

      var resolved = roleStore.ResolveRoles(["Admin", "NoDeleteRestriction"], tenantId: "tenant-a");
      await Assert.That(resolved.HasAll(SmallAppPermissionMask.OrdersDelete)).IsFalse();
      await Assert.That(resolved.HasAll(SmallAppPermissionMask.OrdersRead)).IsTrue();

      await Assert.That(() => SmallAppPermissionMask.Empty.WithBit(50)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => new SmallAppPermissionMask(1UL << 50, 0UL)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => SmallAppPermissionMask.FromUnderlyingMask(PermissionMask128.AllBits)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => SmallAppPermissionMask.FromFlags128(PermissionMask128.AllBits.ToFlags128())).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task ScopedPermissionEvaluatorHandlesDefaultResolvedSubjectMembershipsSafely()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(
         engine,
         roleStore,
         new DefaultStructMembershipStore());

      var result = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "svc:worker",
         TenantId = "acme",
         TokenScopes = ["proj:read"],
         TreatTokenScopesAsGrants = true,
         AttenuateByTokenScopes = true,
         RequiredMask = DomainProjectPermissionMask.Read
      });

      await Assert.That(result.IsAllowed).IsTrue();
   }

   [Test]
   public async Task PolicyEngineRejectsInvertedMfaElevationWindowAndInMemoryDeleteGroupReportsImplicitRemoval()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var now = clock.GetUtcNow();
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);

      var invertedReq = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "u1",
         GrantedMask = SmallAppPermissionMask.OrdersDelete,
         RequiredMask = SmallAppPermissionMask.OrdersDelete,
         RequireMfa = true,
         MfaVerifiedAtUtc = now.AddSeconds(30),
         MfaElevationExpiresAtUtc = now.AddSeconds(10)
      };

      var invertedRes = engine.Evaluate(in invertedReq);
      await Assert.That(invertedRes.IsAllowed).IsFalse();
      await Assert.That(invertedRes.DenyReason).IsEqualTo(PermissionDenyReason.MfaExpired);

      var memberships = new InMemoryPermissionMembershipStore(clock);
      await memberships.AddMemberToGroupAsync("implicit-ops", "u1", "acme");
      await memberships.AssignRoleToGroupAsync("implicit-ops", "Admin", "acme");

      var deleted = await memberships.DeleteGroupAsync("implicit-ops", "acme");
      var resolved = await memberships.ResolveMembershipsAsync("u1", "acme");

      await Assert.That(deleted).IsTrue();
      await Assert.That(resolved.GroupIds.Length).IsEqualTo(0);
      await Assert.That(resolved.RoleNames.Length).IsEqualTo(0);
   }

   [Test]
   public async Task DenyingCompileTimeRoleImplyingPermissionSuppressesDerivedPermissionsAndHonorsExpandImplicationsFalse()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var catalog = SmallAppPermissionCatalog.Instance;
      var roleStore = new InMemoryRolePermissionStore<SmallAppPermissionMask>(catalog);
      var overrides = new InMemorySubjectPermissionOverrideStore<SmallAppPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(catalog, clock);
      var evaluator = new ScopedPermissionEvaluator<SmallAppPermissionMask>(engine, roleStore, overrideStore: overrides);

      await overrides.SetSubjectOverrideAsync(
         "user:deleter",
         SmallAppPermissionMask.Empty,
         explicitDenies: SmallAppPermissionMask.OrdersDelete,
         tenantId: "acme");

      var deniedWrite = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:deleter",
         TenantId = "acme",
         TokenRoles = ["Deleter"],
         RequiredMask = SmallAppPermissionMask.OrdersWrite
      });

      var deniedRead = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:deleter",
         TenantId = "acme",
         TokenRoles = ["Deleter"],
         RequiredMask = SmallAppPermissionMask.OrdersRead
      });

      await Assert.That(deniedWrite.IsAllowed).IsFalse();
      await Assert.That(deniedRead.IsAllowed).IsFalse();

      roleStore.SetRole(
         "BlockDelete",
         SmallAppPermissionMask.Empty,
         tenantId: "acme",
         explicitDenyMask: SmallAppPermissionMask.OrdersDelete);

      var resolvedCombined = roleStore.ResolveRoles(["Deleter", "BlockDelete"], "acme");
      await Assert.That(resolvedCombined.IsEmpty).IsTrue();

      var unexpandedWrite = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:other",
         TenantId = "acme",
         TokenRoles = ["Deleter"],
         RequiredMask = SmallAppPermissionMask.OrdersWrite,
         ExpandImplications = false
      });

      var unexpandedDelete = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:other",
         TenantId = "acme",
         TokenRoles = ["Deleter"],
         RequiredMask = SmallAppPermissionMask.OrdersDelete,
         ExpandImplications = false
      });

      await Assert.That(unexpandedWrite.IsAllowed).IsFalse();
      await Assert.That(unexpandedDelete.IsAllowed).IsTrue();
   }

   [Test]
   public async Task DeletingGroupRemovesOrphanedOverridesAcrossStandaloneAndDiInMemoryStores()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var overrides = new InMemorySubjectPermissionOverrideStore<SmallAppPermissionMask>(clock);
      var roleStore = new InMemoryRolePermissionStore<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<SmallAppPermissionMask>(engine, roleStore, memberships, overrides);

      await memberships.UpsertGroupAsync("team-ops", "Ops", "acme");
      await memberships.AddMemberToGroupAsync("team-ops", "user:old", "acme");
      await overrides.SetGroupOverrideAsync("team-ops", SmallAppPermissionMask.OrdersDelete, tenantId: "acme");
      var revisionBeforeDelete = overrides.Revision;

      var deleted = await memberships.DeleteGroupAsync("team-ops", "acme");
      await Assert.That(deleted).IsTrue();
      await Assert.That(overrides.Revision).IsGreaterThan(revisionBeforeDelete);

      await memberships.UpsertGroupAsync("team-ops", "New Low Priv Team", "acme");
      await memberships.AddMemberToGroupAsync("team-ops", "user:new", "acme");

      var recreatedEval = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:new",
         TenantId = "acme",
         RequiredMask = SmallAppPermissionMask.OrdersDelete
      });

      await Assert.That(recreatedEval.IsAllowed).IsFalse();

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddBeskarPermissionSet<DomainOrgPermissionMask, DomainOrgPermissionCatalog>();
      services.AddBeskarPermissionSet<DomainProjectPermissionMask, DomainProjectPermissionCatalog>();

      await using var provider = services.BuildServiceProvider();
      var diMemberships = provider.GetRequiredService<IPermissionMembershipStore>();
      var orgOverrides = provider.GetRequiredService<ISubjectPermissionOverrideStore<DomainOrgPermissionMask>>();
      var projOverrides = provider.GetRequiredService<ISubjectPermissionOverrideStore<DomainProjectPermissionMask>>();

      await orgOverrides.SetGroupOverrideAsync("implicit-override-only", DomainOrgPermissionMask.Audit, tenantId: "acme");
      await projOverrides.SetGroupOverrideAsync("implicit-override-only", DomainProjectPermissionMask.Delete, tenantId: "acme");

      var deletedImplicit = await diMemberships.DeleteGroupAsync("implicit-override-only", "acme");
      await Assert.That(deletedImplicit).IsTrue();

      string[] implicitGroupIds = ["implicit-override-only"];
      var orgAfter = await orgOverrides.ResolveOverridesAsync("u1", implicitGroupIds, "acme");
      var projAfter = await projOverrides.ResolveOverridesAsync("u1", implicitGroupIds, "acme");

      await Assert.That(orgAfter.AdditionalGrants.IsEmpty).IsTrue();
      await Assert.That(projAfter.AdditionalGrants.IsEmpty).IsTrue();
   }

   [Test]
   public async Task ScopedEvaluatorNormalizesWhitespaceSessionIdAndPolicyEngineRejectsMinValueMfaTimestamp()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      var roleStore = new InMemoryRolePermissionStore<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance);
      var elevations = new InMemoryMfaElevationStore(clock);
      var engine = new PermissionPolicyEngine<SmallAppPermissionMask>(SmallAppPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<SmallAppPermissionMask>(engine, roleStore, elevationStore: elevations);

      var whitespaceSessionRes = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         SessionId = "   ",
         TenantId = "acme",
         DirectGrants = SmallAppPermissionMask.OrdersDelete,
         RequiredMask = SmallAppPermissionMask.OrdersDelete,
         RequireMfa = true
      });

      await Assert.That(whitespaceSessionRes.IsAllowed).IsFalse();
      await Assert.That(whitespaceSessionRes.DenyReason).IsEqualTo(PermissionDenyReason.MfaRequired);

      var minValueMfaReq = new PermissionEvaluationRequest<SmallAppPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         GrantedMask = SmallAppPermissionMask.OrdersDelete,
         RequiredMask = SmallAppPermissionMask.OrdersDelete,
         RequireMfa = true,
         MaxMfaAge = null,
         MfaVerifiedAtUtc = default(DateTimeOffset)
      };

      var minValueMfaRes = engine.Evaluate(in minValueMfaReq);
      await Assert.That(minValueMfaRes.IsAllowed).IsFalse();
      await Assert.That(minValueMfaRes.DenyReason).IsEqualTo(PermissionDenyReason.MfaRequired);
   }

   private sealed class DefaultStructMembershipStore : IPermissionMembershipStore
   {
      public ValueTask UpsertGroupAsync(string groupId, string displayName, string? tenantId = null, PermissionScope scope = default, string? parentGroupId = null, CancellationToken ct = default)
         => ValueTask.CompletedTask;

      public ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
         => ValueTask.FromResult(false);

      public ValueTask<PermissionGroupInfo?> GetGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
         => ValueTask.FromResult<PermissionGroupInfo?>(null);

      public ValueTask<IReadOnlyList<PermissionGroupInfo>> ListGroupsAsync(string? tenantId = null, PermissionScope? scope = null, CancellationToken ct = default)
         => ValueTask.FromResult<IReadOnlyList<PermissionGroupInfo>>([]);

      public ValueTask AddMemberToGroupAsync(string groupId, string subjectId, string? tenantId = null, DateTimeOffset? expiresAtUtc = null, CancellationToken ct = default)
         => ValueTask.CompletedTask;

      public ValueTask<bool> RemoveMemberFromGroupAsync(string groupId, string subjectId, string? tenantId = null, CancellationToken ct = default)
         => ValueTask.FromResult(false);

      public ValueTask<IReadOnlyList<string>> ListGroupMembersAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
         => ValueTask.FromResult<IReadOnlyList<string>>([]);

      public ValueTask AssignRoleToSubjectAsync(string subjectId, string roleName, string? tenantId = null, PermissionScope scope = default, DateTimeOffset? expiresAtUtc = null, CancellationToken ct = default)
         => ValueTask.CompletedTask;

      public ValueTask<bool> RevokeRoleFromSubjectAsync(string subjectId, string roleName, string? tenantId = null, PermissionScope scope = default, CancellationToken ct = default)
         => ValueTask.FromResult(false);

      public ValueTask AssignRoleToGroupAsync(string groupId, string roleName, string? tenantId = null, PermissionScope scope = default, DateTimeOffset? expiresAtUtc = null, CancellationToken ct = default)
         => ValueTask.CompletedTask;

      public ValueTask<bool> RevokeRoleFromGroupAsync(string groupId, string roleName, string? tenantId = null, PermissionScope scope = default, CancellationToken ct = default)
         => ValueTask.FromResult(false);

      public ValueTask<ResolvedSubjectMemberships> ResolveMembershipsAsync(string subjectId, string? tenantId = null, ReadOnlyMemory<PermissionScope> scopeHierarchy = default, CancellationToken ct = default)
         => ValueTask.FromResult(default(ResolvedSubjectMemberships));
   }
}
