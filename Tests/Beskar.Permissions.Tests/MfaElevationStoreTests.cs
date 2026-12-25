using System.Globalization;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class MfaElevationStoreTests
{
   [Test]
   public async Task SessionBoundElevationIsolatesSessionsTenantsAndScopesWithTickExactExpiry()
   {
      var start = new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new PermissionsTestClock(start);
      var store = new InMemoryMfaElevationStore(clock);

      var projA = PermissionScope.Project("proj-a");
      var projB = PermissionScope.Project("proj-b");
      var org = PermissionScope.Organization("acme");

      var grant = await store.GrantElevationAsync(
         "user:alice",
         TimeSpan.FromMinutes(30),
         tenantId: "acme",
         sessionId: "sess-laptop",
         scope: projA,
         method: "totp");

      await Assert.That(grant.VerifiedAtUtc).IsEqualTo(start);
      await Assert.That(grant.ExpiresAtUtc).IsEqualTo(start.AddMinutes(30));
      await Assert.That(grant.Method).IsEqualTo("totp");

      var match = await store.GetActiveElevationAsync("user:alice", "acme", "sess-laptop", PermissionScope.Chain(org, projA));
      var wrongSession = await store.GetActiveElevationAsync("user:alice", "acme", "sess-phone", PermissionScope.Chain(org, projA));
      var noSession = await store.GetActiveElevationAsync("user:alice", "acme", null, PermissionScope.Chain(org, projA));
      var wrongProject = await store.GetActiveElevationAsync("user:alice", "acme", "sess-laptop", PermissionScope.Chain(org, projB));
      var wrongTenantCase = await store.GetActiveElevationAsync("user:alice", "ACME", "sess-laptop", PermissionScope.Chain(org, projA));
      var wrongUser = await store.GetActiveElevationAsync("user:bob", "acme", "sess-laptop", PermissionScope.Chain(org, projA));

      await Assert.That(match).IsNotNull();
      await Assert.That(wrongSession).IsNull();
      await Assert.That(noSession).IsNull();
      await Assert.That(wrongProject).IsNull();
      await Assert.That(wrongTenantCase).IsNull();
      await Assert.That(wrongUser).IsNull();

      clock.Advance(TimeSpan.FromMinutes(30) - TimeSpan.FromTicks(1));
      var oneTickBefore = await store.GetActiveElevationAsync("user:alice", "acme", "sess-laptop", PermissionScope.Chain(projA));
      await Assert.That(oneTickBefore).IsNotNull();

      clock.Advance(TimeSpan.FromTicks(1));
      var exactExpiry = await store.GetActiveElevationAsync("user:alice", "acme", "sess-laptop", PermissionScope.Chain(projA));
      await Assert.That(exactExpiry).IsNull();
   }

   [Test]
   public async Task SubjectWideGlobalElevationCoversAllSessionsAndChildScopesUntilRevoked()
   {
      var clock = new PermissionsTestClock(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
      var store = new InMemoryMfaElevationStore(clock);

      await store.GrantElevationAsync(
         "user:alice",
         TimeSpan.FromMinutes(30),
         tenantId: "acme",
         sessionId: null,
         scope: PermissionScope.Global,
         method: "webauthn");

      var hierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-1"));

      var sessA = await store.GetActiveElevationAsync("user:alice", "acme", "sess-a", hierarchy);
      var sessB = await store.GetActiveElevationAsync("user:alice", "acme", "sess-b", hierarchy);
      var sessNull = await store.GetActiveElevationAsync("user:alice", "acme", null, hierarchy);

      await Assert.That(sessA).IsNotNull();
      await Assert.That(sessB).IsNotNull();
      await Assert.That(sessNull).IsNotNull();

      var revokedSingle = await store.RevokeElevationAsync("user:alice", "acme", sessionId: "sess-a");
      await Assert.That(revokedSingle).IsFalse();
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-a", hierarchy)).IsNotNull();

      var revokedAll = await store.RevokeElevationAsync("user:alice", "acme");
      await Assert.That(revokedAll).IsTrue();
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-a", hierarchy)).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("user:alice", "acme", "sess-b", hierarchy)).IsNull();
   }

   [Test]
   public async Task ScopedPermissionEvaluatorCombinesElevationStoreWithMaxMfaAgeAndTokenFreshness()
   {
      var start = new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new PermissionsTestClock(start);
      var memberships = new InMemoryPermissionMembershipStore(clock);
      var roleStore = new InMemoryRolePermissionStore<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance);
      var overrides = new InMemorySubjectPermissionOverrideStore<DomainProjectPermissionMask>(clock);
      var elevations = new InMemoryMfaElevationStore(clock);
      var engine = new PermissionPolicyEngine<DomainProjectPermissionMask>(DomainProjectPermissionCatalog.Instance, clock);
      var evaluator = new ScopedPermissionEvaluator<DomainProjectPermissionMask>(engine, roleStore, memberships, overrides, elevations);

      var org = PermissionScope.Organization("acme");
      var proj = PermissionScope.Project("proj-apollo");
      var hierarchy = PermissionScope.Chain(org, proj);

      await memberships.AssignRoleToSubjectAsync("user:alice", "Maintainer", "acme", org);

      var before = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-1",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(30)
      });

      await Assert.That(before.IsAllowed).IsFalse();
      await Assert.That(before.DenyReason).IsEqualTo(PermissionDenyReason.MfaRequired);

      await elevations.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(30), "acme", "sess-1", org, "totp");

      var allowedSess1 = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-1",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(30)
      });

      var deniedSess2 = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-2",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(30)
      });

      await Assert.That(allowedSess1.IsAllowed).IsTrue();
      await Assert.That(deniedSess2.IsAllowed).IsFalse();
      await Assert.That(deniedSess2.DenyReason).IsEqualTo(PermissionDenyReason.MfaRequired);

      clock.Advance(TimeSpan.FromMinutes(12));

      var stillValid30m = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-1",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(30)
      });

      var staleFor10m = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-1",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(10)
      });

      var fresherTokenMfa = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-1",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(10),
         MfaVerifiedAtUtc = clock.GetUtcNow().AddMinutes(-1)
      });

      await Assert.That(stillValid30m.IsAllowed).IsTrue();
      await Assert.That(staleFor10m.IsAllowed).IsFalse();
      await Assert.That(staleFor10m.DenyReason).IsEqualTo(PermissionDenyReason.MfaExpired);
      await Assert.That(fresherTokenMfa.IsAllowed).IsTrue();

      await elevations.RevokeElevationAsync("user:alice", "acme", "sess-1");

      var afterRevoke = await evaluator.EvaluateAsync(new ScopedPermissionEvaluationRequest<DomainProjectPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user:alice",
         TenantId = "acme",
         TargetTenantId = "acme",
         SessionId = "sess-1",
         ScopeHierarchy = hierarchy,
         RequiredMask = DomainProjectPermissionMask.Deploy,
         RequireMfa = true,
         MaxMfaAge = TimeSpan.FromMinutes(30)
      });

      await Assert.That(afterRevoke.IsAllowed).IsFalse();
      await Assert.That(afterRevoke.DenyReason).IsEqualTo(PermissionDenyReason.MfaRequired);
   }

   [Test]
   public async Task GrantElevationRejectsInvalidDurationIdentifiersAndControlCharacters()
   {
      var store = new InMemoryMfaElevationStore();

      var zeroDurationThrew = false;

      try
      {
         await store.GrantElevationAsync("user:alice", TimeSpan.Zero);
      }
      catch (ArgumentOutOfRangeException)
      {
         zeroDurationThrew = true;
      }

      var controlTenantThrew = false;

      try
      {
         await store.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(5), tenantId: "acme\r\n");
      }
      catch (ArgumentException)
      {
         controlTenantThrew = true;
      }

      var longMethodThrew = false;

      try
      {
         await store.GrantElevationAsync("user:alice", TimeSpan.FromMinutes(5), method: new string('m', 65));
      }
      catch (ArgumentException)
      {
         longMethodThrew = true;
      }

      await Assert.That(zeroDurationThrew).IsTrue();
      await Assert.That(controlTenantThrew).IsTrue();
      await Assert.That(longMethodThrew).IsTrue();
   }

   [Test]
   public async Task BoundedMaxEntriesPrunesExpiredAndEvictsSoonestExpiringFailClosed()
   {
      var start = new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);
      var clock = new PermissionsTestClock(start);
      var store = new InMemoryMfaElevationStore(clock, maxEntries: 64);

      await store.GrantElevationAsync("user:soonest", TimeSpan.FromMinutes(5), tenantId: "acme");

      for (var i = 0; i < 62; i++)
      {
         await store.GrantElevationAsync(string.Create(CultureInfo.InvariantCulture, $"user:mid-{i}"), TimeSpan.FromMinutes(20), tenantId: "acme");
      }

      await store.GrantElevationAsync("user:longest", TimeSpan.FromMinutes(30), tenantId: "acme");
      await store.GrantElevationAsync("user:overflow", TimeSpan.FromMinutes(25), tenantId: "acme");

      await Assert.That(await store.GetActiveElevationAsync("user:soonest", "acme")).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("user:mid-0", "acme")).IsNotNull();
      await Assert.That(await store.GetActiveElevationAsync("user:longest", "acme")).IsNotNull();
      await Assert.That(await store.GetActiveElevationAsync("user:overflow", "acme")).IsNotNull();

      clock.Advance(TimeSpan.FromMinutes(21));

      await store.GrantElevationAsync("user:fresh", TimeSpan.FromMinutes(15), tenantId: "acme");

      await Assert.That(await store.GetActiveElevationAsync("user:mid-0", "acme")).IsNull();
      await Assert.That(await store.GetActiveElevationAsync("user:longest", "acme")).IsNotNull();
      await Assert.That(await store.GetActiveElevationAsync("user:overflow", "acme")).IsNotNull();
      await Assert.That(await store.GetActiveElevationAsync("user:fresh", "acme")).IsNotNull();
   }
}
