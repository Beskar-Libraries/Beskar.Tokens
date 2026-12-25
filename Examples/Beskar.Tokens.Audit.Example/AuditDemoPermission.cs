using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.Audit.Example;

/// <summary>
/// Permission catalog used by the <c>Beskar.Tokens.Audit</c> example.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Analyst", "reports:read", Description = "Read-only reporting analyst")]
[PermissionRole("VaultOperator", "*", Description = "Full vault operator")]
[PermissionRole("ComplianceOfficer", "reports:read", "reports:export", Denies = ["vault:purge"], Description = "Compliance officer with explicit vault purge deny")]
public enum AuditDemoPermission
{
   /// <summary>Read compliance reports.</summary>
   [Permission("reports:read", Category = "Reports")]
   ReportsRead = 0,

   /// <summary>Export compliance reports (implies reports:read).</summary>
   [Permission("reports:export", Category = "Reports", Implies = ["reports:read"])]
   ReportsExport = 1,

   /// <summary>Permanently purge sealed vault records.</summary>
   [Permission("vault:purge", Category = "Vault")]
   VaultPurge = 64
}
