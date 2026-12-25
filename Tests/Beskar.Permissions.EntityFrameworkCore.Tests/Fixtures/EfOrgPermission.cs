using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Member", "org:list")]
[PermissionRole("Owner", "*")]
public enum EfOrgPermission
{
   [Permission("org:list")]
   List = 0,

   [Permission("org:settings")]
   Settings = 1,

   [Permission("org:billing")]
   Billing = 2
}
