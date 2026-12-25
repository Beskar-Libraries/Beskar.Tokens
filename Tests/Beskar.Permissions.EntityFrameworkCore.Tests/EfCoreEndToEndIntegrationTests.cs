using System.Net;
using System.Net.Http.Headers;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Pipelines;
using Beskar.Tokens.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.EntityFrameworkCore.Tests;

public sealed class EfCoreEndToEndIntegrationTests
{
   [Test]
   public async Task EmbeddedModelInHostDbContextSupportsModularDomainsAndSharedRoleCatalog()
   {
      var clock = new EfTestClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      await using var sqlite = await SqliteTestDatabase<HostAppDbContext>.CreateAsync(static o => new HostAppDbContext(o));

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddSingleton(sqlite.Factory);
      services.AddBeskarPermissionSetEntityFrameworkCore<EfOrgPermissionMask, EfOrgPermissionCatalog, HostAppDbContext>("Org");
      services.AddBeskarPermissionSetEntityFrameworkCore<EfProjectPermissionMask, EfProjectPermissionCatalog, HostAppDbContext>("Project");

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      await using (var db = sqlite.CreateDbContext())
      {
         db.Projects.Add(new HostProjectRecord { Id = "proj-1", Name = "Apollo" });
         await db.SaveChangesAsync();
      }

      var orgRoles = provider.GetRequiredService<IRolePermissionStore<EfOrgPermissionMask>>();
      var projRoles = provider.GetRequiredService<IRolePermissionStore<EfProjectPermissionMask>>();
      var memberships = provider.GetRequiredService<IPermissionMembershipStore>();
      var orgEval = provider.GetRequiredService<IScopedPermissionEvaluator<EfOrgPermissionMask>>();
      var projEval = provider.GetRequiredService<IScopedPermissionEvaluator<EfProjectPermissionMask>>();

      var shared = new SharedRoleCatalog();
      shared.ConfigureRole("SecAuditor", role => role
         .On(orgRoles, EfOrgPermissionMask.List | EfOrgPermissionMask.Billing)
         .On(projRoles, EfProjectPermissionMask.Read, explicitDenyMask: EfProjectPermissionMask.Delete),
         tenantId: "acme");

      await memberships.AssignRoleToSubjectAsync("user:aud", "Owner", "acme", PermissionScope.Project("proj-1"));
      await memberships.AssignRoleToSubjectAsync("user:aud", "SecAuditor", "acme", PermissionScope.Organization("acme"));

      var orgDecision = await orgEval.EvaluateAsync(new()
      {
         IsAuthenticated = true,
         SubjectId = "user:aud",
         TenantId = "acme",
         ScopeHierarchy = [PermissionScope.Organization("acme")],
         RequiredMask = EfOrgPermissionMask.Billing
      });

      var projRead = await projEval.EvaluateAsync(new()
      {
         IsAuthenticated = true,
         SubjectId = "user:aud",
         TenantId = "acme",
         ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-1")),
         RequiredMask = EfProjectPermissionMask.Read
      });

      var projDelete = await projEval.EvaluateAsync(new()
      {
         IsAuthenticated = true,
         SubjectId = "user:aud",
         TenantId = "acme",
         ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-1")),
         RequiredMask = EfProjectPermissionMask.Delete
      });

      await using (var verifyDb = sqlite.CreateDbContext())
      {
         var count = await verifyDb.Projects.CountAsync();
         await Assert.That(count).IsEqualTo(1);
      }

      await Assert.That(orgDecision.IsAllowed).IsTrue();
      await Assert.That(projRead.IsAllowed).IsTrue();
      await Assert.That(projDelete.IsAllowed).IsFalse();
      await Assert.That(projDelete.DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
   }

   [Test]
   public async Task AspNetCoreRequirePermissionsEnforcesSqliteScopedGroupsOverridesAndDynamicRoles()
   {
      var start = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      await using var sqlite = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddSingleton(sqlite.Factory);
      builder.Services.AddBeskarTokens();
      builder.Services.AddBeskarPermissionSetEntityFrameworkCore<EfProjectPermissionMask, EfProjectPermissionCatalog, BeskarPermissionsDbContext>("Project");

      await using var app = builder.Build();

      var asymKeys = (InMemoryAsymmetricTokenKeyProvider)app.Services.GetRequiredService<IAsymmetricTokenKeyProvider>();
      asymKeys.GenerateKey("test-ed25519", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         RejectInvalidCredentialsImmediately = true,
         JwtValidation = new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.EdDSA],
            ExpectedIssuer = "https://test.local",
            ExpectedAudience = "projects-api"
         }
      });

      static PermissionScope[] ProjectScope(HttpContext ctx)
      {
         var org = ctx.Request.RouteValues["orgId"] as string;
         var proj = ctx.Request.RouteValues["projectId"] as string;
         return PermissionScope.Chain(PermissionScope.Organization(org!), PermissionScope.Project(proj!));
      }

      app.MapPost("/org/{orgId}/projects/{projectId}/write", static () => Results.Text("ok"))
         .RequirePermissions(
            EfProjectPermissionMask.Write,
            targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
            scopeResolver: ProjectScope);

      app.MapPost("/org/{orgId}/projects/{projectId}/deploy", static () => Results.Text("deployed"))
         .RequirePermissions(
            EfProjectPermissionMask.Deploy,
            targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
            scopeResolver: ProjectScope);

      await app.StartAsync();

      try
      {
         var jwtService = app.Services.GetRequiredService<IJwtTokenService>();
         var memberships = app.Services.GetRequiredService<IPermissionMembershipStore>();
         var overrides = app.Services.GetRequiredService<ISubjectPermissionOverrideStore<EfProjectPermissionMask>>();
         var roles = app.Services.GetRequiredService<EfCoreRolePermissionStore<EfProjectPermissionMask, BeskarPermissionsDbContext>>();

         await memberships.UpsertGroupAsync("team:eng", "Engineering", "acme", PermissionScope.Organization("acme"));
         await memberships.UpsertGroupAsync("team:api", "API", "acme", PermissionScope.Organization("acme"), parentGroupId: "team:eng");
         await memberships.AssignRoleToGroupAsync("team:eng", "Contributor", "acme", PermissionScope.Project("proj-1"));
         await memberships.AddMemberToGroupAsync("team:api", "user:bob", "acme");

         var bobToken = jwtService.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.EdDSA,
            Subject = "user:bob",
            Issuer = "https://test.local",
            Audiences = ["projects-api"],
            TenantId = "acme",
            Lifetime = TimeSpan.FromHours(4)
         }).Success!;

         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

         var writeProj1 = await PostAsync(client, "/org/acme/projects/proj-1/write", bobToken);
         var writeProj2 = await PostAsync(client, "/org/acme/projects/proj-2/write", bobToken);
         var deployBefore = await PostAsync(client, "/org/acme/projects/proj-1/deploy", bobToken);

         await overrides.SetSubjectOverrideAsync(
            "user:bob",
            EfProjectPermissionMask.Deploy,
            tenantId: "acme",
            scope: PermissionScope.Project("proj-1"),
            expiresAtUtc: start.AddMinutes(30));

         var deployDuringJit = await PostAsync(client, "/org/acme/projects/proj-1/deploy", bobToken);
         clock.Advance(TimeSpan.FromMinutes(31));
         var deployAfterJit = await PostAsync(client, "/org/acme/projects/proj-1/deploy", bobToken);

         await roles.SetRoleAsync(
            "Contributor",
            EfProjectPermissionMask.Read | EfProjectPermissionMask.Write | EfProjectPermissionMask.Deploy,
            tenantId: "acme");

         var deployViaDbRole = await PostAsync(client, "/org/acme/projects/proj-1/deploy", bobToken);

         await Assert.That(writeProj1).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(writeProj2).IsEqualTo(HttpStatusCode.Forbidden);
         await Assert.That(deployBefore).IsEqualTo(HttpStatusCode.Forbidden);
         await Assert.That(deployDuringJit).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(deployAfterJit).IsEqualTo(HttpStatusCode.Forbidden);
         await Assert.That(deployViaDbRole).IsEqualTo(HttpStatusCode.OK);
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task PipelinePermissionBridgeEvaluatesSqliteScopedGroupsAndJitOverrides()
   {
      var start = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
      var clock = new EfTestClock(start);
      await using var sqlite = await SqliteTestDatabase<BeskarPermissionsDbContext>.CreateAsync(static o => new BeskarPermissionsDbContext(o));

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddSingleton(sqlite.Factory);
      services.AddBeskarPermissionSetEntityFrameworkCore<EfProjectPermissionMask, EfProjectPermissionCatalog, BeskarPermissionsDbContext>("Project");

      await using var provider = services.BuildServiceProvider();

      var memberships = provider.GetRequiredService<IPermissionMembershipStore>();
      var overrides = provider.GetRequiredService<ISubjectPermissionOverrideStore<EfProjectPermissionMask>>();
      var evaluator = provider.GetRequiredService<IScopedPermissionEvaluator<EfProjectPermissionMask>>();

      await memberships.UpsertGroupAsync("proj-1:ops", "Proj1 Ops", "acme", PermissionScope.Project("proj-1"));
      await memberships.AssignRoleToGroupAsync("proj-1:ops", "Maintainer", "acme", PermissionScope.Project("proj-1"));
      await memberships.AddMemberToGroupAsync("proj-1:ops", "user:pipe", "acme");
      await overrides.SetSubjectOverrideAsync(
         "user:pipe",
         EfProjectPermissionMask.Secrets,
         tenantId: "acme",
         scope: PermissionScope.Project("proj-1"),
         expiresAtUtc: start.AddMinutes(15));

      var principal = new PipelinePrincipal(
         "user:pipe",
         "Pipeline Worker",
         "acme",
         [],
         [],
         start.AddHours(1));

      var allowed = await evaluator.EvaluateAsync(
         principal,
         EfProjectPermissionMask.Deploy | EfProjectPermissionMask.Secrets,
         scopeHierarchy: [PermissionScope.Project("proj-1")],
         targetTenantId: "acme");

      var otherProject = await evaluator.EvaluateAsync(
         principal,
         EfProjectPermissionMask.Deploy,
         scopeHierarchy: [PermissionScope.Project("proj-2")],
         targetTenantId: "acme");

      var malformedPrincipal = new PipelinePrincipal(
         "user:pipe",
         "Pipeline Worker",
         "acme",
         [],
         ["prm:NOT_VALID"],
         start.AddHours(1));

      var malformedDenied = await evaluator.EvaluateAsync(
         malformedPrincipal,
         EfProjectPermissionMask.Deploy,
         scopeHierarchy: [PermissionScope.Project("proj-1")],
         targetTenantId: "acme");

      clock.Advance(TimeSpan.FromMinutes(16));

      var expiredJit = await evaluator.EvaluateAsync(
         principal,
         EfProjectPermissionMask.Secrets,
         scopeHierarchy: [PermissionScope.Project("proj-1")],
         targetTenantId: "acme");

      await Assert.That(allowed.IsAllowed).IsTrue();
      await Assert.That(otherProject.IsAllowed).IsFalse();
      await Assert.That(malformedDenied.IsAllowed).IsFalse();
      await Assert.That(expiredJit.IsAllowed).IsFalse();
   }

   private static async Task<HttpStatusCode> PostAsync(HttpClient client, string path, string jwt)
   {
      using var request = new HttpRequestMessage(HttpMethod.Post, path);
      request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
      using var response = await client.SendAsync(request);
      return response.StatusCode;
   }
}
