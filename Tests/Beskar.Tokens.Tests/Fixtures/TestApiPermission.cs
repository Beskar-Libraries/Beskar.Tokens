using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Reader", "orders:read")]
[PermissionRole("Writer", "orders:write", Inherits = ["Reader"])]
public enum TestApiPermission
{
   [Permission("orders:read")]
   OrdersRead = 0,

   [Permission("orders:write", Implies = ["orders:read"])]
   OrdersWrite = 1,

   [Permission("admin:root")]
   AdminRoot = 64
}
