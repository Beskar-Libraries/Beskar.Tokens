using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.ProjectsApp.Example.Permissions;

/// <summary>
/// Project-level modular permission catalog sharing the same canonical role names (<c>Viewer</c>, <c>Contributor</c>, <c>Maintainer</c>, <c>Owner</c>).
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Viewer", "code:read", Description = "Read-only project viewer")]
[PermissionRole("Contributor", "code:push", Inherits = ["Viewer"], Description = "Can read and push code branches")]
[PermissionRole("Maintainer", "pr:merge", "deploy:staging", "groups:manage", Inherits = ["Contributor"], Description = "Can merge PRs, manage project groups, and deploy staging")]
[PermissionRole("Owner", "*", Description = "Full project owner")]
public enum ProjectPermission
{
   /// <summary>Read source code and issues.</summary>
   [Permission("code:read", Category = "Code")]
   CodeRead = 0,

   /// <summary>Push commits to feature branches (implies code:read).</summary>
   [Permission("code:push", Category = "Code", Implies = ["code:read"])]
   CodePush = 1,

   /// <summary>Merge pull requests into protected branches (implies code:push).</summary>
   [Permission("pr:merge", Category = "Code", Implies = ["code:push"])]
   PrMerge = 2,

   /// <summary>Deploy builds to staging environments (implies code:read).</summary>
   [Permission("deploy:staging", Category = "Deploy", Implies = ["code:read"])]
   DeployStaging = 10,

   /// <summary>Deploy builds to production environments (implies deploy:staging).</summary>
   [Permission("deploy:prod", Category = "Deploy", Implies = ["deploy:staging"])]
   DeployProd = 11,

   /// <summary>Manage project environment secrets.</summary>
   [Permission("secrets:manage", Category = "Security")]
   SecretsManage = 20,

   /// <summary>Manage project-local groups and memberships.</summary>
   [Permission("groups:manage", Category = "Access")]
   GroupsManage = 30,

   /// <summary>Permanently delete the project.</summary>
   [Permission("project:delete", Category = "Lifecycle")]
   ProjectDelete = 64
}
