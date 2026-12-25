using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Viewer", "proj:read")]
[PermissionRole("Contributor", "proj:write", Inherits = ["Viewer"])]
[PermissionRole("Maintainer", "proj:deploy", Inherits = ["Contributor"])]
[PermissionRole("RestrictedAdmin", "*", Denies = ["proj:delete"])]
[PermissionRole("Owner", "*")]
public enum EfProjectPermission
{
   [Permission("proj:read")]
   Read = 0,

   [Permission("proj:write", Implies = ["proj:read"])]
   Write = 1,

   [Permission("proj:deploy", Implies = ["proj:read"])]
   Deploy = 2,

   [Permission("proj:secrets")]
   Secrets = 3,

   [Permission("proj:delete")]
   Delete = 4
}
