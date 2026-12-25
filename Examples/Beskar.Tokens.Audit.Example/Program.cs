using System.Globalization;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.DependencyInjection;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.Audit.Example;

/// <summary>
/// Standalone example demonstrating <c>Beskar.Tokens.Audit</c> capturing authentication lifecycle events
/// (API keys, JWTs, TOTP lockouts, Argon2id password checks) and permission policy decisions into a
/// tamper-evident SHA-256 hash-chained <c>Beskar.Audit</c> trail.
/// </summary>
public static class Program
{
   /// <summary>Runs the <c>Beskar.Tokens.Audit</c> adapter example.</summary>
   public static async Task Main()
   {
      Console.WriteLine("=== Beskar.Tokens.Audit Adapter Example ===");
      Console.WriteLine();

      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddInMemorySink();
      services.AddBeskarTokens(
         totpOptions: new TotpOptions
         {
            MaxFailedAttempts = 2,
            LockoutDuration = TimeSpan.FromMinutes(10)
         },
         passwordHasherOptions: PasswordHasherOptions.OwaspInteractive);
      services.AddBeskarTokensAudit(new TokenAuditOptions
      {
         Category = "security.auth",
         AuditSuccessfulValidations = true,
         AuditAllowedPermissions = true
      });
      services.AddBeskarPermissionSet<AuditDemoPermissionMask, AuditDemoPermissionCatalog>(auditAllowedChecks: true);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var apiKeys = provider.GetRequiredService<IApiKeyService>();
      var jwt = provider.GetRequiredService<IJwtTokenService>();
      var totp = provider.GetRequiredService<ITotpService>();
      var passwordHasher = provider.GetRequiredService<IPasswordHasher>();
      var permEngine = provider.GetRequiredService<PermissionPolicyEngine<AuditDemoPermissionMask>>();
      var roleStore = provider.GetRequiredService<IRolePermissionStore<AuditDemoPermissionMask>>();
      var auditSink = provider.GetRequiredService<BeskarTokensAuditSink>();
      var memorySink = provider.GetRequiredService<InMemoryAuditSink>();

      var createdKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-auditor",
         TenantId = "tenant-fin",
         Name = "Compliance Exporter",
         Scopes = ["reports:export"]
      })).Success;

      _ = await apiKeys.ValidateAsync(createdKey.PlaintextKey.AsMemory());
      _ = await apiKeys.RevokeAsync(createdKey.Record.PublicId);

      var issuedJwt = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "officer-7",
         TenantId = "tenant-fin",
         Roles = ["ComplianceOfficer"],
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      _ = jwt.Validate(issuedJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      _ = jwt.Validate("eyJhbGciOiJub25lIn0.eyJzdWIiOiJhdHRhY2tlciJ9.sig".AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });

      var enrollment = totp.CreateEnrollment("BeskarVault", "officer-7@fin.io").Success;
      _ = totp.VerifyTotpBase32(enrollment.SecretBase32.AsSpan(), "000000".AsSpan(), subjectKey: "officer-7");
      _ = totp.VerifyTotpBase32(enrollment.SecretBase32.AsSpan(), "000000".AsSpan(), subjectKey: "officer-7");

      const string officerPassword = "Vault-Compliance-Password!99";
      var passwordHash = passwordHasher.HashPassword(officerPassword.AsSpan()).Success;
      _ = passwordHasher.VerifyPassword(officerPassword.AsSpan(), passwordHash.AsSpan());
      _ = passwordHasher.VerifyPassword("Wrong-Password!".AsSpan(), passwordHash.AsSpan());

      roleStore.ResolveRolesWithDenies(["VaultOperator", "ComplianceOfficer"], out var grants, out var denies, "tenant-fin");
      var ctx = new PrincipalPermissionContext<AuditDemoPermissionMask>(
         subjectId: "officer-7",
         tenantId: "tenant-fin",
         grantedMask: grants,
         explicitDenyMask: denies,
         mfaVerifiedAtUtc: null);

      var allowReq = ctx.CreateRequest(AuditDemoPermissionMask.ReportsExport, targetTenantId: "tenant-fin", resource: "reports/q4", action: "GET");
      var denyReq = ctx.CreateRequest(AuditDemoPermissionMask.VaultPurge, targetTenantId: "tenant-fin", resource: "vault/records", action: "DELETE");
      var mfaReq = ctx.CreateRequest(AuditDemoPermissionMask.ReportsExport, targetTenantId: "tenant-fin", requireMfa: true, resource: "reports/q4", action: "POST");

      var allowDecision = permEngine.Evaluate(in allowReq);
      var denyDecision = permEngine.Evaluate(in denyReq);
      var mfaDecision = permEngine.Evaluate(in mfaReq);

      Console.WriteLine($"1. Permission decisions -> export={allowDecision.IsAllowed}, purge={denyDecision.DenyReason.ToFastString()}, stepUpMfa={mfaDecision.DenyReason.ToFastString()}.");

      await auditSink.FlushAsync();

      var records = memorySink.Snapshot();
      var leakedSecret = records.Any(r =>
         r.Message is not null
         && (r.Message.Contains(createdKey.PlaintextKey, StringComparison.Ordinal)
            || r.Message.Contains(issuedJwt, StringComparison.Ordinal)
            || r.Message.Contains(enrollment.SecretBase32, StringComparison.Ordinal)
            || r.Message.Contains(officerPassword, StringComparison.Ordinal)));

      Console.WriteLine($"2. Flushed {records.Count.ToString(CultureInfo.InvariantCulture)} audit records (recorded={auditSink.TotalRecorded.ToString(CultureInfo.InvariantCulture)}, dropped={auditSink.TotalDropped.ToString(CultureInfo.InvariantCulture)}, failed={auditSink.TotalFailed.ToString(CultureInfo.InvariantCulture)}, secretLeak={leakedSecret}).");

      foreach (var group in records.GroupBy(static r => r.ScopeId))
      {
         var ordered = group.OrderBy(static r => r.ScopeSequence.Value).ToList();
         var verification = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(ordered));
         Console.WriteLine($"   Scope '{group.Key}': chain valid={verification.IsValid}, verified={verification.VerifiedCount.ToString(CultureInfo.InvariantCulture)}");
      }

      Console.WriteLine();
      Console.WriteLine("Beskar.Tokens.Audit example completed cleanly.");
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
