using System.Globalization;
using System.Net.Http.Headers;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Beskar.Permissions.ProjectsApp.Example.Data;
using Beskar.Permissions.ProjectsApp.Example.Permissions;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Stores;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.ProjectsApp.Example;

/// <summary>
/// Full-stack runnable example ("BeskarForge") demonstrating modular <c>[PermissionSet]</c> domains,
/// a shared role catalog, SQLite-backed EF Core teams/nested groups/project-local groups, per-user and per-group
/// runtime DB overrides with JIT expiry, runtime role deviations, SQLite-persisted step-up MFA elevations,
/// 512-bit permission masks, live Minimal API enforcement with Ed25519 JWTs, and a tamper-evident <c>Beskar.Audit</c> hash chain.
/// </summary>
public static class Program
{
   private const string TenantId = "acme";
   private const string Issuer = "https://auth.beskarforge.local";
   private const string Audience = "beskarforge-api";

   /// <summary>Runs the BeskarForge end-to-end example.</summary>
   public static async Task Main()
   {
      Console.WriteLine("=== BeskarForge: Full-Stack Projects, Teams, Groups, DB Overrides & 512-Bit RBAC Example ===");
      Console.WriteLine();

      var clock = new ExampleClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));

      await using var sqliteConnection = new SqliteConnection("DataSource=:memory:");
      await sqliteConnection.OpenAsync();

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");

      builder.Services.AddSingleton<TimeProvider>(clock);
      builder.Services.AddDbContextFactory<BeskarForgeDbContext>(options => options.UseSqlite(sqliteConnection));

      builder.Services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddInMemorySink();

      builder.Services.AddBeskarTokens();
      builder.Services.AddBeskarTokensAudit(new TokenAuditOptions
      {
         Category = "beskarforge.security",
         AuditSuccessfulValidations = false,
         AuditAllowedPermissions = true
      });

      builder.Services.AddBeskarPermissionSetEntityFrameworkCore<OrgPermissionMask, OrgPermissionCatalog, BeskarForgeDbContext>(
         permissionSetName: "Org",
         auditAllowedChecks: true);

      builder.Services.AddBeskarPermissionSetEntityFrameworkCore<ProjectPermissionMask, ProjectPermissionCatalog, BeskarForgeDbContext>(
         permissionSetName: "Project",
         auditAllowedChecks: true);

      builder.Services.AddBeskarPermissionSetEntityFrameworkCore<EnterpriseFeaturePermissionMask, EnterpriseFeaturePermissionCatalog, BeskarForgeDbContext>(
         permissionSetName: "EnterpriseFeature",
         auditAllowedChecks: false);

      await using var app = builder.Build();

      var dbFactory = app.Services.GetRequiredService<IDbContextFactory<BeskarForgeDbContext>>();

      await using (var setupDb = await dbFactory.CreateDbContextAsync())
      {
         await setupDb.Database.EnsureCreatedAsync();
      }

      var asymKeys = (InMemoryAsymmetricTokenKeyProvider)app.Services.GetRequiredService<IAsymmetricTokenKeyProvider>();
      asymKeys.GenerateKey("beskarforge-ed25519-v1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      app.UseBeskarTokens(new BeskarTokenAuthOptions
      {
         RejectInvalidCredentialsImmediately = true,
         JwtValidation = new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.EdDSA],
            ExpectedIssuer = Issuer,
            ExpectedAudience = Audience
         }
      });

      app.MapBeskarJwks();
      MapBeskarForgeEndpoints(app);

      await SeedDatabaseAndRbacAsync(app.Services, dbFactory);

      await app.StartAsync();

      try
      {
         var jwtService = app.Services.GetRequiredService<IJwtTokenService>();
         var membershipStore = app.Services.GetRequiredService<IPermissionMembershipStore>();
         var mfaElevationStore = app.Services.GetRequiredService<EfCoreMfaElevationStore<BeskarForgeDbContext>>();
         var projectRoleStore = app.Services.GetRequiredService<EfCoreRolePermissionStore<ProjectPermissionMask, BeskarForgeDbContext>>();
         var projectOverrideStore = app.Services.GetRequiredService<ISubjectPermissionOverrideStore<ProjectPermissionMask>>();
         var enterpriseEvaluator = app.Services.GetRequiredService<IScopedPermissionEvaluator<EnterpriseFeaturePermissionMask>>();
         var auditSink = app.Services.GetRequiredService<BeskarTokensAuditSink>();
         var memoryAuditSink = app.Services.GetRequiredService<InMemoryAuditSink>();

         var aliceJwt = IssueUserJwt(jwtService, "user:alice", clock.GetUtcNow(), withMfa: true);
         var bobJwt = IssueUserJwt(jwtService, "user:bob", clock.GetUtcNow(), withMfa: true);
         var carolJwt = IssueUserJwt(jwtService, "user:carol", clock.GetUtcNow(), withMfa: true);
         var daveJwt = IssueUserJwt(jwtService, "user:dave", clock.GetUtcNow(), withMfa: false);

         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

         // Scenario 1: Modular OrgPermission catalog (separate enum per domain) + cascading Org Owner
         var (aliceOrgStatus, _) = await SendAsync(client, HttpMethod.Get, "/org/acme/settings", aliceJwt);
         var (aliceZeusStatus, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-zeus/code", aliceJwt);
         var (bobOrgStatus, bobOrgBody) = await SendAsync(client, HttpMethod.Get, "/org/acme/settings", bobJwt);
         var (bobListStatus, _) = await SendAsync(client, HttpMethod.Get, "/org/acme/projects", bobJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"1. Modular OrgPermission -> Alice settings={aliceOrgStatus}, Alice cascade proj-zeus={aliceZeusStatus}, Bob settings={bobOrgStatus} ({bobOrgBody}), Bob listProjects={bobListStatus}."));

         // Scenario 2: Nested org team inheritance (team:backend -> parent team:engineering -> Contributor on proj-apollo only)
         var (bobPushApollo, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/code", bobJwt);
         var (bobPushZeus, bobZeusBody) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-zeus/code", bobJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"2. Nested team inheritance -> Bob push proj-apollo={bobPushApollo}, push proj-zeus={bobPushZeus} ({bobZeusBody})."));

         // Scenario 3: Project-local group grant (proj-apollo:release-squad grants DeployProd ONLY inside proj-apollo)
         await membershipStore.AddMemberToGroupAsync("proj-apollo:release-squad", "user:bob", TenantId);

         var (bobProdApollo, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", bobJwt);
         var (bobProdZeus, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-zeus/deploy/prod", bobJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"3. Project-local group join -> Bob deploy prod proj-apollo={bobProdApollo}, proj-zeus={bobProdZeus}."));

         // Scenario 4: Security group explicit deny overrides release-squad grant (Carol is in both)
         var (carolPushApollo, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/code", carolJwt);
         var (carolProdApollo, carolProdBody) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", carolJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"4. Group explicit deny -> Carol push={carolPushApollo}, deploy prod={carolProdApollo} ({carolProdBody})."));

         // Scenario 5: Time-bounded JIT DB override on a single user (Dave gets 1h DeployStaging on proj-apollo)
         var (daveBefore, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/staging", daveJwt);

         await projectOverrideStore.SetSubjectOverrideAsync(
            subjectId: "user:dave",
            additionalGrants: ProjectPermissionMask.DeployStaging,
            tenantId: TenantId,
            scope: PermissionScope.Project("proj-apollo"),
            expiresAtUtc: clock.GetUtcNow().AddHours(1),
            reason: "INC-4042 staging hotfix verification");

         var (daveDuring, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/staging", daveJwt);
         var (daveOtherProject, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-zeus/deploy/staging", daveJwt);

         clock.Advance(TimeSpan.FromMinutes(61));
         var (daveAfterExpiry, daveExpiredBody) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/staging", daveJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"5. JIT DB override (Dave) -> before={daveBefore}, active(apollo)={daveDuring}, active(zeus)={daveOtherProject}, after +61m={daveAfterExpiry} ({daveExpiredBody})."));

         // Scenario 6: Runtime DB role deviation from compile-time [PermissionRole("Contributor")]
         var (bobMergeBefore, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/pr/merge", bobJwt);

         await projectRoleStore.SetRoleAsync(
            roleName: "Contributor",
            mask: ProjectPermissionMask.CodeRead | ProjectPermissionMask.CodePush | ProjectPermissionMask.PrMerge,
            tenantId: TenantId);

         var (bobMergeExpanded, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/pr/merge", bobJwt);

         await projectRoleStore.RemoveRoleAsync("Contributor", TenantId);
         var (bobMergeReverted, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/pr/merge", bobJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"6. Runtime DB role deviation ('Contributor') -> compileDefault={bobMergeBefore}, dbExpanded={bobMergeExpanded}, reverted={bobMergeReverted}."));

         // Scenario 7: Leaving a project group revokes access immediately without reissuing JWT
         var bobFreshMfaJwt = IssueUserJwt(jwtService, "user:bob", clock.GetUtcNow(), withMfa: true);
         var (bobProdBeforeLeave, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", bobFreshMfaJwt);

         await membershipStore.RemoveMemberFromGroupAsync("proj-apollo:release-squad", "user:bob", TenantId);
         var (bobProdAfterLeave, bobLeftBody) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", bobFreshMfaJwt);

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"7. Instant group removal -> Bob deploy prod before={bobProdBeforeLeave}, after leave={bobProdAfterLeave} ({bobLeftBody})."));

         // Scenario 8: SQLite-persisted step-up MFA elevation window + expiry pruning
         var aliceNoMfaJwt = IssueUserJwt(jwtService, "user:alice", clock.GetUtcNow(), withMfa: false);
         var (aliceNoMfaBefore, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", aliceNoMfaJwt);

         await mfaElevationStore.GrantElevationAsync(
            subjectId: "user:alice",
            duration: TimeSpan.FromMinutes(15),
            tenantId: TenantId,
            scope: PermissionScope.Project("proj-apollo"),
            method: "totp");

         var (aliceElevatedApollo, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", aliceNoMfaJwt);
         var (aliceElevatedZeus, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-zeus/deploy/prod", aliceNoMfaJwt);

         clock.Advance(TimeSpan.FromMinutes(16));
         var (aliceAfterMfaExpiry, _) = await SendAsync(client, HttpMethod.Post, "/org/acme/projects/proj-apollo/deploy/prod", aliceNoMfaJwt);
         var prunedElevations = await mfaElevationStore.PruneExpiredAsync();

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"8. SQLite step-up MFA elevation (Alice) -> before={aliceNoMfaBefore}, elevated(apollo)={aliceElevatedApollo}, unscoped(zeus)={aliceElevatedZeus}, after +16m={aliceAfterMfaExpiry}, pruned={prunedElevations}."));

         // Scenario 9: 512-bit scale (PermissionMask512 low/high Flags256 pair + cross-half implications) & Audit verification
         var full512 = enterpriseEvaluator.Catalog.ExpandImplications(EnterpriseFeaturePermissionMask.GovernanceAttest);
         var (low256, high256) = full512.ToFlags256Pair();
         var roundTripPair = EnterpriseFeaturePermissionMask.FromFlags256Pair(low256, high256);
         var compact512 = full512.ToCompactString();
         var parsed512 = EnterpriseFeaturePermissionMask.Parse(compact512, CultureInfo.InvariantCulture);

         var eval512 = await enterpriseEvaluator.EvaluateAsync(new()
         {
            IsAuthenticated = true,
            SubjectId = "user:alice",
            TenantId = TenantId,
            ScopeHierarchy = PermissionScope.Chain(PermissionScope.Organization(TenantId)),
            RequiredMask = EnterpriseFeaturePermissionMask.CoreRead
               | EnterpriseFeaturePermissionMask.AnalyticsExport
               | EnterpriseFeaturePermissionMask.AiTrain
               | EnterpriseFeaturePermissionMask.GovernanceAttest
         });

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"9. 512-bit mask (low/high Flags256) -> compact='{compact512}', roundTrip={parsed512 == full512 && roundTripPair == full512}, lowCount={full512.LowMask.Count}, highCount={full512.HighMask.Count}, alice512Allowed={eval512.IsAllowed}."));

         await auditSink.FlushAsync();
         var auditRecords = memoryAuditSink.Snapshot();
         var allChainsValid = true;
         var verifiedCount = 0;

         foreach (var group in auditRecords.GroupBy(static r => r.ScopeId))
         {
            var ordered = group.OrderBy(static r => r.ScopeSequence.Value).ToList();
            var check = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(ordered));
            allChainsValid &= check.IsValid;
            verifiedCount += check.VerifiedCount;
         }

         Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"10. Tamper-evident Beskar.Audit SHA-256 trail -> records={auditRecords.Count}, verified={verifiedCount}, allChainsValid={allChainsValid}."));
      }
      finally
      {
         await app.StopAsync();
      }

      Console.WriteLine();
      Console.WriteLine("BeskarForge example completed cleanly.");
   }

   private static void MapBeskarForgeEndpoints(WebApplication app)
   {
      static PermissionScope[] ResolveOrgScope(HttpContext ctx)
      {
         var orgId = ctx.Request.RouteValues["orgId"] as string;
         return string.IsNullOrWhiteSpace(orgId)
            ? [PermissionScope.Global]
            : PermissionScope.Chain(PermissionScope.Organization(orgId));
      }

      static PermissionScope[] ResolveProjectScope(HttpContext ctx)
      {
         var orgId = ctx.Request.RouteValues["orgId"] as string;
         var projectId = ctx.Request.RouteValues["projectId"] as string;

         if (string.IsNullOrWhiteSpace(orgId) || string.IsNullOrWhiteSpace(projectId))
         {
            return [PermissionScope.Global];
         }

         return PermissionScope.Chain(
            PermissionScope.Organization(orgId),
            PermissionScope.Project(projectId));
      }

      app.MapGet("/org/{orgId}/settings", static (HttpContext ctx, string orgId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"org\":\"{orgId}\",\"subject\":\"{auth.SubjectId}\",\"section\":\"settings\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         OrgPermissionMask.SettingsManage,
         targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
         scopeResolver: ResolveOrgScope);

      app.MapGet("/org/{orgId}/projects", static async (HttpContext ctx, string orgId, IDbContextFactory<BeskarForgeDbContext> dbFactory) =>
      {
         await using var db = await dbFactory.CreateDbContextAsync(ctx.RequestAborted);
         var count = await db.Projects.CountAsync(p => p.TenantId == orgId, ctx.RequestAborted);
         return Results.Text(
            string.Create(CultureInfo.InvariantCulture, $"{{\"org\":\"{orgId}\",\"projectCount\":{count}}}"),
            "application/json; charset=utf-8");
      }).RequirePermissions(
         OrgPermissionMask.ProjectsList,
         targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
         scopeResolver: ResolveOrgScope);

      app.MapPost("/org/{orgId}/projects/{projectId}/code", static (HttpContext ctx, string orgId, string projectId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"org\":\"{orgId}\",\"project\":\"{projectId}\",\"action\":\"code:push\",\"subject\":\"{auth.SubjectId}\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         ProjectPermissionMask.CodePush,
         targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
         scopeResolver: ResolveProjectScope);

      app.MapPost("/org/{orgId}/projects/{projectId}/pr/merge", static (HttpContext ctx, string orgId, string projectId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"org\":\"{orgId}\",\"project\":\"{projectId}\",\"action\":\"pr:merge\",\"subject\":\"{auth.SubjectId}\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         ProjectPermissionMask.PrMerge,
         targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
         scopeResolver: ResolveProjectScope);

      app.MapPost("/org/{orgId}/projects/{projectId}/deploy/staging", static (HttpContext ctx, string orgId, string projectId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"org\":\"{orgId}\",\"project\":\"{projectId}\",\"action\":\"deploy:staging\",\"subject\":\"{auth.SubjectId}\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         ProjectPermissionMask.DeployStaging,
         targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
         scopeResolver: ResolveProjectScope);

      app.MapPost("/org/{orgId}/projects/{projectId}/deploy/prod", static (HttpContext ctx, string orgId, string projectId) =>
      {
         var auth = ctx.GetBeskarAuthContext();
         return Results.Text(
            $"{{\"org\":\"{orgId}\",\"project\":\"{projectId}\",\"action\":\"deploy:prod\",\"subject\":\"{auth.SubjectId}\"}}",
            "application/json; charset=utf-8");
      }).RequirePermissions(
         ProjectPermissionMask.DeployProd,
         requireMfa: true,
         maxMfaAge: TimeSpan.FromMinutes(30),
         targetTenantResolver: static ctx => ctx.Request.RouteValues["orgId"] as string,
         scopeResolver: ResolveProjectScope);
   }

   private static async Task SeedDatabaseAndRbacAsync(IServiceProvider services, IDbContextFactory<BeskarForgeDbContext> dbFactory)
   {
      await using (var db = await dbFactory.CreateDbContextAsync())
      {
         db.Users.AddRange(
            new AppUserEntity { UserId = "user:alice", TenantId = TenantId, DisplayName = "Alice Mercer", Email = "alice@acme.dev" },
            new AppUserEntity { UserId = "user:bob", TenantId = TenantId, DisplayName = "Bob Vance", Email = "bob@acme.dev" },
            new AppUserEntity { UserId = "user:carol", TenantId = TenantId, DisplayName = "Carol Contractor", Email = "carol@vendor.io" },
            new AppUserEntity { UserId = "user:dave", TenantId = TenantId, DisplayName = "Dave QA", Email = "dave@acme.dev" });

         db.Projects.AddRange(
            new AppProjectEntity { ProjectId = "proj-apollo", TenantId = TenantId, Name = "Apollo Orbital Engine", Description = "Core propulsion control plane" },
            new AppProjectEntity { ProjectId = "proj-zeus", TenantId = TenantId, Name = "Zeus Billing Core", Description = "High-assurance settlement ledger" });

         await db.SaveChangesAsync();
      }

      var orgRoles = services.GetRequiredService<IRolePermissionStore<OrgPermissionMask>>();
      var projectRoles = services.GetRequiredService<IRolePermissionStore<ProjectPermissionMask>>();
      var memberships = services.GetRequiredService<IPermissionMembershipStore>();
      var projectOverrides = services.GetRequiredService<ISubjectPermissionOverrideStore<ProjectPermissionMask>>();

      // SharedRoleCatalog coordinates a custom cross-domain role consistently across separate modular permission sets.
      var sharedCatalog = new SharedRoleCatalog();
      sharedCatalog.ConfigureRole("SecurityAuditor", role => role
         .On(orgRoles, OrgPermissionMask.ProjectsList | OrgPermissionMask.AuditRead)
         .On(projectRoles, ProjectPermissionMask.CodeRead, explicitDenyMask: ProjectPermissionMask.DeployProd | ProjectPermissionMask.ProjectDelete),
         TenantId);

      // Register Alice as Owner in org scope + PlatformOperator in the 512-bit enterprise domain.
      await memberships.AssignRoleToSubjectAsync("user:alice", "Owner", TenantId, PermissionScope.Organization(TenantId));
      await memberships.AssignRoleToSubjectAsync("user:alice", "PlatformOperator", TenantId, PermissionScope.Organization(TenantId));

      // Org-wide nested teams: team:backend inherits from team:engineering.
      await memberships.UpsertGroupAsync("team:engineering", "Engineering", TenantId, PermissionScope.Organization(TenantId));
      await memberships.UpsertGroupAsync("team:backend", "Backend Platform", TenantId, PermissionScope.Organization(TenantId), parentGroupId: "team:engineering");

      // Engineering team gets Org Member (lists org projects without leaking project writes) + Project Contributor on proj-apollo ONLY.
      await memberships.AssignRoleToGroupAsync("team:engineering", "Member", TenantId, PermissionScope.Organization(TenantId));
      await memberships.AssignRoleToGroupAsync("team:engineering", "Contributor", TenantId, PermissionScope.Project("proj-apollo"));

      // Project-local group strictly scoped to proj-apollo with DB override granting DeployProd.
      await memberships.UpsertGroupAsync("proj-apollo:release-squad", "Apollo Release Squad", TenantId, PermissionScope.Project("proj-apollo"));
      await projectOverrides.SetGroupOverrideAsync(
         groupId: "proj-apollo:release-squad",
         additionalGrants: ProjectPermissionMask.DeployProd,
         tenantId: TenantId,
         scope: PermissionScope.Project("proj-apollo"),
         reason: "Approved production deployers for Apollo");

      // Organization-wide security policy group with explicit DB deny on production deploys & secrets.
      await memberships.UpsertGroupAsync("group:contractors", "External Contractors", TenantId, PermissionScope.Global);
      await projectOverrides.SetGroupOverrideAsync(
         groupId: "group:contractors",
         additionalGrants: ProjectPermissionMask.Empty,
         explicitDenies: ProjectPermissionMask.DeployProd | ProjectPermissionMask.SecretsManage,
         tenantId: TenantId,
         scope: PermissionScope.Global,
         reason: "SOC2 policy: external contractors cannot deploy production or manage secrets");

      // Assign users to their teams/groups in SQLite.
      await memberships.AddMemberToGroupAsync("team:backend", "user:bob", TenantId);

      await memberships.AddMemberToGroupAsync("team:backend", "user:carol", TenantId);
      await memberships.AddMemberToGroupAsync("proj-apollo:release-squad", "user:carol", TenantId);
      await memberships.AddMemberToGroupAsync("group:contractors", "user:carol", TenantId);

      await memberships.AssignRoleToSubjectAsync("user:dave", "Viewer", TenantId, PermissionScope.Organization(TenantId));
      await memberships.AssignRoleToSubjectAsync("user:dave", "Viewer", TenantId, PermissionScope.Project("proj-apollo"));
   }

   private static string IssueUserJwt(IJwtTokenService jwtService, string subjectId, DateTimeOffset nowUtc, bool withMfa)
   {
      var result = jwtService.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         Subject = subjectId,
         Issuer = Issuer,
         Audiences = [Audience],
         TenantId = TenantId,
         AuthMethods = withMfa ? ["pwd", "mfa"] : ["pwd"],
         AuthTimeUtc = withMfa ? nowUtc : null,
         Lifetime = TimeSpan.FromHours(4)
      });

      if (result.Failed || result.Success is null)
      {
         throw new InvalidOperationException($"Failed to issue JWT for {subjectId}: {result.Error.Message}");
      }

      return result.Success;
   }

   private static async Task<(int StatusCode, string Body)> SendAsync(HttpClient client, HttpMethod method, string path, string jwt)
   {
      using var request = new HttpRequestMessage(method, path);
      request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
      using var response = await client.SendAsync(request);
      var body = await response.Content.ReadAsStringAsync();
      return ((int)response.StatusCode, body);
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsyncEnumerable(IReadOnlyList<AuditRecord> list)
   {
      for (var i = 0; i < list.Count; i++)
      {
         yield return list[i];
         await Task.Yield();
      }
   }
}
