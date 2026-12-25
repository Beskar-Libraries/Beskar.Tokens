using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class ScopedGroupsAndOverridesTests
{
   [Test]
   public async Task PermissionScopeValidatesNormalizesParsesAndDeduplicatesChains()
   {
      var org = PermissionScope.Organization("acme");
      var proj = PermissionScope.Project("proj-apollo");
      var team = PermissionScope.Team("backend");
      var custom = PermissionScope.For("env", "prod-eu");

      var uppercaseScopeThrew = false;

      try
      {
         _ = PermissionScope.For("Env", "prod-eu");
      }
      catch (ArgumentException)
      {
         uppercaseScopeThrew = true;
      }

      await Assert.That(uppercaseScopeThrew).IsTrue();

      await Assert.That(PermissionScope.Global.IsGlobal).IsTrue();
      await Assert.That(org.Value).IsEqualTo("org:acme");
      await Assert.That(proj.Value).IsEqualTo("project:proj-apollo");
      await Assert.That(team.Value).IsEqualTo("team:backend");
      await Assert.That(custom.Value).IsEqualTo("env:prod-eu");
      await Assert.That(PermissionScope.Parse("project:proj-apollo")).IsEqualTo(proj);
      await Assert.That(PermissionScope.TryParse("org:acme".AsSpan(), out var parsedOrg)).IsTrue();
      await Assert.That(parsedOrg).IsEqualTo(org);

      await Assert.That(PermissionScope.TryParse("badscope".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionScope.TryParse(":missingkind".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionScope.TryParse("org:".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionScope.TryParse("org:has\nnewline".AsSpan(), out _)).IsFalse();

      var chain = PermissionScope.Chain(org, proj, org, PermissionScope.Global, team);
      await Assert.That(chain.Length).IsEqualTo(4);
      await Assert.That(chain[0]).IsEqualTo(PermissionScope.Global);
      await Assert.That(chain[1]).IsEqualTo(org);
      await Assert.That(chain[2]).IsEqualTo(proj);
      await Assert.That(chain[3]).IsEqualTo(team);
   }

   [Test]
   public async Task NestedGroupsInheritRolesAndRejectSelfOrMultiHopCycles()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);

      await memberships.UpsertGroupAsync("team:eng", "Engineering", "acme", PermissionScope.Organization("acme"));
      await memberships.UpsertGroupAsync("team:platform", "Platform", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:eng");
      await memberships.UpsertGroupAsync("team:storage", "Storage", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:platform");

      await memberships.AssignRoleToGroupAsync("team:eng", "Contributor", "acme", PermissionScope.Project("proj-a"));
      await memberships.AddMemberToGroupAsync("team:storage", "user:bob", "acme");

      var resolved = await memberships.ResolveMembershipsAsync(
         "user:bob",
         "acme",
         PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-a")));

      await Assert.That(resolved.GroupIds.Contains("team:storage")).IsTrue();
      await Assert.That(resolved.GroupIds.Contains("team:platform")).IsTrue();
      await Assert.That(resolved.GroupIds.Contains("team:eng")).IsTrue();
      await Assert.That(resolved.RoleNames.Contains("Contributor")).IsTrue();

      var selfCycleThrew = false;

      try
      {
         await memberships.UpsertGroupAsync("team:eng", "Engineering", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:eng");
      }
      catch (InvalidOperationException)
      {
         selfCycleThrew = true;
      }

      var multiHopCycleThrew = false;

      try
      {
         await memberships.UpsertGroupAsync("team:eng", "Engineering", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:storage");
      }
      catch (InvalidOperationException)
      {
         multiHopCycleThrew = true;
      }

      await Assert.That(selfCycleThrew).IsTrue();
      await Assert.That(multiHopCycleThrew).IsTrue();
   }

   [Test]
   public async Task ProjectLocalGroupsStayStrictlyIsolatedToTheirOwnProjectScope()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides);

      await memberships.UpsertGroupAsync("proj-a:release", "Project A Release", "acme", PermissionScope.Project("proj-a"));
      await memberships.AssignRoleToGroupAsync("proj-a:release", "Maintainer", "acme", PermissionScope.Global);
      await overrides.SetGroupOverrideAsync("proj-a:release", DomainProjectPermissionMask.Delete, tenantId: "acme", scope: PermissionScope.Global);
      await memberships.AddMemberToGroupAsync("proj-a:release", "user:sara", "acme");

      var onProjA = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:sara",
         TenantId = "acme",
         ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-a")),
         RequiredMask = DomainProjectPermissionMask.Deploy | DomainProjectPermissionMask.Delete
      });

      var onProjB = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:sara",
         TenantId = "acme",
         ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-b")),
         RequiredMask = DomainProjectPermissionMask.Read
      });

      await Assert.That(onProjA.IsAllowed).IsTrue();
      await Assert.That(onProjB.IsAllowed).IsFalse();
      await Assert.That(onProjB.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
   }

   [Test]
   public async Task GroupAndSubjectOverridesSupportJitExpiryAndExplicitDenyPrecedence()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides);

      await memberships.UpsertGroupAsync("group:contractors", "Contractors", "acme", PermissionScope.Global);
      await memberships.AddMemberToGroupAsync("group:contractors", "user:dave", "acme");
      await memberships.AssignRoleToSubjectAsync("user:dave", "Maintainer", "acme", PermissionScope.Project("proj-a"));

      await overrides.SetGroupOverrideAsync(
         "group:contractors",
         DomainProjectPermissionMask.Empty,
         explicitDenies: DomainProjectPermissionMask.Deploy,
         tenantId: "acme",
         scope: PermissionScope.Global);

      await overrides.SetSubjectOverrideAsync(
         "user:dave",
         additionalGrants: DomainProjectPermissionMask.Delete | DomainProjectPermissionMask.Deploy,
         tenantId: "acme",
         scope: PermissionScope.Project("proj-a"),
         expiresAtUtc: clock.GetUtcNow().AddMinutes(30));

      var deployCheck = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:dave",
         TenantId = "acme",
         ScopeHierarchy = [PermissionScope.Project("proj-a")],
         RequiredMask = DomainProjectPermissionMask.Deploy
      });

      var deleteBeforeExpiry = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:dave",
         TenantId = "acme",
         ScopeHierarchy = [PermissionScope.Project("proj-a")],
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      clock.Advance(TimeSpan.FromMinutes(30));

      var deleteAtExpiry = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:dave",
         TenantId = "acme",
         ScopeHierarchy = [PermissionScope.Project("proj-a")],
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      await Assert.That(deployCheck.IsAllowed).IsFalse();
      await Assert.That(deployCheck.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
      await Assert.That(deleteBeforeExpiry.IsAllowed).IsTrue();
      await Assert.That(deleteAtExpiry.IsAllowed).IsFalse();
      await Assert.That(deleteAtExpiry.DenyReason).IsEqualTo(PermissionDenyReason.MissingPermissions);
   }

   [Test]
   public async Task CaseSensitiveTenantIsolationPreventsCrossTenantGroupAndOverrideLeakage()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides);

      await memberships.UpsertGroupAsync("team:ops", "Ops", "Acme", PermissionScope.Global);
      await memberships.AssignRoleToGroupAsync("team:ops", "Owner", "Acme", PermissionScope.Global);
      await memberships.AddMemberToGroupAsync("team:ops", "user:1", "Acme");
      await overrides.SetSubjectOverrideAsync("user:1", DomainProjectPermissionMask.Delete, tenantId: "Acme");

      var upperTenant = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:1",
         TenantId = "Acme",
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      var lowerTenant = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:1",
         TenantId = "acme",
         RequiredMask = DomainProjectPermissionMask.Read
      });

      await Assert.That(upperTenant.IsAllowed).IsTrue();
      await Assert.That(lowerTenant.IsAllowed).IsFalse();
   }

   [Test]
   public async Task DeletingGroupRemovesMembershipsAssignmentsAndDetachesChildren()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);

      await memberships.UpsertGroupAsync("team:parent", "Parent", "acme");
      await memberships.UpsertGroupAsync("team:child", "Child", "acme", parentGroupId: "team:parent");
      await memberships.AssignRoleToGroupAsync("team:parent", "Maintainer", "acme");
      await memberships.AddMemberToGroupAsync("team:child", "user:tom", "acme");

      var before = await memberships.ResolveMembershipsAsync("user:tom", "acme");
      await Assert.That(before.RoleNames.Contains("Maintainer")).IsTrue();

      var deleted = await memberships.DeleteGroupAsync("team:parent", "acme");
      var deletedAgain = await memberships.DeleteGroupAsync("team:parent", "acme");
      var childInfo = await memberships.GetGroupAsync("team:child", "acme");
      var after = await memberships.ResolveMembershipsAsync("user:tom", "acme");

      await Assert.That(deleted).IsTrue();
      await Assert.That(deletedAgain).IsFalse();
      await Assert.That(childInfo).IsNotNull();
      await Assert.That(childInfo!.ParentGroupId).IsNull();
      await Assert.That(after.GroupIds.Contains("team:parent")).IsFalse();
      await Assert.That(after.RoleNames.Contains("Maintainer")).IsFalse();
   }

   [Test]
   public async Task TimedMembershipsAndRoleAssignmentsExpireDeterministically()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);

      await memberships.UpsertGroupAsync("team:oncall", "OnCall", "acme");
      await memberships.AssignRoleToGroupAsync("team:oncall", "Maintainer", "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(20));
      await memberships.AddMemberToGroupAsync("team:oncall", "user:oncall", "acme", expiresAtUtc: clock.GetUtcNow().AddMinutes(10));

      var active = await memberships.ResolveMembershipsAsync("user:oncall", "acme");
      await Assert.That(active.GroupIds.Contains("team:oncall")).IsTrue();
      await Assert.That(active.RoleNames.Contains("Maintainer")).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(10));
      var afterMemberExpiry = await memberships.ResolveMembershipsAsync("user:oncall", "acme");
      var membersList = await memberships.ListGroupMembersAsync("team:oncall", "acme");

      await Assert.That(afterMemberExpiry.GroupIds.Length).IsEqualTo(0);
      await Assert.That(afterMemberExpiry.RoleNames.Length).IsEqualTo(0);
      await Assert.That(membersList.Count).IsEqualTo(0);

      await memberships.AddMemberToGroupAsync("team:oncall", "user:oncall", "acme");
      clock.Advance(TimeSpan.FromMinutes(10));
      var afterRoleExpiry = await memberships.ResolveMembershipsAsync("user:oncall", "acme");

      await Assert.That(afterRoleExpiry.GroupIds.Contains("team:oncall")).IsTrue();
      await Assert.That(afterRoleExpiry.RoleNames.Length).IsEqualTo(0);
   }

   [Test]
   public async Task TokenScopeAttenuationCapsDbOverridesAndGroupGrants()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides);

      await memberships.AssignRoleToSubjectAsync("user:bot", "Owner", "acme");
      await overrides.SetSubjectOverrideAsync("user:bot", DomainProjectPermissionMask.All, tenantId: "acme");

      var readAllowed = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:bot",
         TenantId = "acme",
         TokenScopes = ["proj:read"],
         RequiredMask = DomainProjectPermissionMask.Read
      });

      var deleteBlockedByScope = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:bot",
         TenantId = "acme",
         TokenScopes = ["proj:read"],
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      await Assert.That(readAllowed.IsAllowed).IsTrue();
      await Assert.That(deleteBlockedByScope.IsAllowed).IsFalse();
      await Assert.That(deleteBlockedByScope.DenyReason).IsEqualTo(PermissionDenyReason.AttenuatedByScope);
   }

   [Test]
   public async Task SharedRoleCatalogCoordinatesCanonicalRolesAcrossModularPermissionDomains()
   {
      var memberships = new InMemoryPermissionMembershipStore();
      var orgRoles = new InMemoryRolePermissionStore<DomainOrgPermissionMask>(DomainOrgPermissionCatalog.Instance);
      var projectRoles = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var sharedCatalog = new SharedRoleCatalog();

      sharedCatalog.ConfigureRole("ComplianceOfficer", role => role
         .On(orgRoles, DomainOrgPermissionMask.List | DomainOrgPermissionMask.Audit)
         .On(projectRoles, DomainProjectPermissionMask.Read, explicitDenyMask: DomainProjectPermissionMask.Delete),
         tenantId: "acme");

      await memberships.AssignRoleToSubjectAsync("user:auditor", "Owner", "acme", PermissionScope.Project("proj-x"));
      await memberships.AssignRoleToSubjectAsync("user:auditor", "ComplianceOfficer", "acme", PermissionScope.Organization("acme"));

      var orgEvaluator = new ScopedPermissionEvaluator<DomainOrgPermissionMask>(
         new PermissionPolicyEngine<DomainOrgPermissionMask>(DomainOrgPermissionCatalog.Instance),
         orgRoles,
         memberships);

      var projectEvaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(
         new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance),
         projectRoles,
         memberships);

      var orgAudit = await orgEvaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainOrgPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:auditor",
         TenantId = "acme",
         ScopeHierarchy = [PermissionScope.Organization("acme")],
         RequiredMask = DomainOrgPermissionMask.Audit
      });

      var projectRead = await projectEvaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:auditor",
         TenantId = "acme",
         ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-x")),
         RequiredMask = DomainProjectPermissionMask.Read
      });

      var projectDelete = await projectEvaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:auditor",
         TenantId = "acme",
         ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-x")),
         RequiredMask = DomainProjectPermissionMask.Delete
      });

      await Assert.That(sharedCatalog.ContainsRole("complianceofficer")).IsTrue();
      await Assert.That(orgAudit.IsAllowed).IsTrue();
      await Assert.That(projectRead.IsAllowed).IsTrue();
      await Assert.That(projectDelete.IsAllowed).IsFalse();
      await Assert.That(projectDelete.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
   }

   [Test]
   public async Task ConcurrentGroupMutationsOverridesAndScopedEvaluationsRemainConsistent()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides);

      await memberships.UpsertGroupAsync("team:core", "Core", "acme");
      await memberships.AssignRoleToGroupAsync("team:core", "Contributor", "acme");

      var tasks = new Task[16];

      for (var t = 0; t < tasks.Length; t++)
      {
         var workerId = t;
         tasks[t] = Task.Run(async () =>
         {
            var subject = $"user:{workerId}";

            for (var i = 0; i < 40; i++)
            {
               await memberships.AddMemberToGroupAsync("team:core", subject, "acme");
               await overrides.SetSubjectOverrideAsync(subject, DomainProjectPermissionMask.Deploy, tenantId: "acme", scope: PermissionScope.Project("proj-c"));

               var decision = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
               {
                  IsAuthenticated = true,
                  SubjectId = subject,
                  TenantId = "acme",
                  ScopeHierarchy = [PermissionScope.Project("proj-c")],
                  RequiredMask = DomainProjectPermissionMask.Write | DomainProjectPermissionMask.Deploy
               });

               if (!decision.IsAllowed)
               {
                  throw new InvalidOperationException("Expected concurrent evaluation to allow write+deploy.");
               }

               await overrides.RemoveSubjectOverrideAsync(subject, "acme", PermissionScope.Project("proj-c"));
               await memberships.RemoveMemberFromGroupAsync("team:core", subject, "acme");
            }
         });
      }

      await Task.WhenAll(tasks);

      var finalMembers = await memberships.ListGroupMembersAsync("team:core", "acme");
      await Assert.That(finalMembers.Count).IsEqualTo(0);
   }
}
