using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Member", "org:list")]
[PermissionRole("Admin", "org:list", "org:teams", "org:settings")]
[PermissionRole("Owner", "*")]
public enum DomainOrgPermission
{
   [Permission("org:list")]
   List = 0,

   [Permission("org:teams")]
   Teams = 1,

   [Permission("org:settings")]
   Settings = 2,

   [Permission("org:audit")]
   Audit = 3
}
