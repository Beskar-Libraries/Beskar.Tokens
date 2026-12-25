using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.ProjectsApp.Example.Permissions;

/// <summary>
/// Organization-level modular permission catalog (default best practice: separate enum per domain).
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Member", "org:projects:list", Description = "Organization member who can view the project directory without implicit project write access")]
[PermissionRole("Viewer", "org:projects:list", Description = "Can view organization metadata and project directory")]
[PermissionRole("Contributor", "org:projects:list", Description = "Standard engineering contributor")]
[PermissionRole("Maintainer", "org:projects:list", "org:teams:manage", Description = "Can manage teams and view projects")]
[PermissionRole("Owner", "*", Description = "Full organization owner")]
public enum OrgPermission
{
   /// <summary>List organization projects.</summary>
   [Permission("org:projects:list", Category = "Organization")]
   ProjectsList = 0,

   /// <summary>Create new projects inside the organization.</summary>
   [Permission("org:projects:create", Category = "Organization", Implies = ["org:projects:list"])]
   ProjectsCreate = 1,

   /// <summary>Manage organization teams and group memberships.</summary>
   [Permission("org:teams:manage", Category = "Teams")]
   TeamsManage = 2,

   /// <summary>Modify organization-wide security and billing settings.</summary>
   [Permission("org:settings:manage", Category = "Settings")]
   SettingsManage = 3,

   /// <summary>Inspect organization tamper-evident audit logs.</summary>
   [Permission("org:audit:read", Category = "Security")]
   AuditRead = 4
}
