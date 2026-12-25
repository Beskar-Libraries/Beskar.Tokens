using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.AspNetCore.Example;

/// <summary>
/// Permission catalog used by the <c>Beskar.Tokens.AspNetCore</c> Minimal API example.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Reader", "orders:read", Description = "Read-only order viewer")]
[PermissionRole("Editor", "orders:write", Inherits = ["Reader"], Description = "Order editor")]
[PermissionRole("Manager", "orders:delete", Inherits = ["Editor"], Description = "Order manager with delete capability")]
[PermissionRole("AuditedManager", "*", Denies = ["orders:delete"], Description = "Manager with explicit delete restriction")]
public enum WebApiPermission
{
   /// <summary>Read orders.</summary>
   [Permission("orders:read", Category = "Orders")]
   OrdersRead = 0,

   /// <summary>Create or update orders (implies orders:read).</summary>
   [Permission("orders:write", Category = "Orders", Implies = ["orders:read"])]
   OrdersWrite = 1,

   /// <summary>Delete orders (implies orders:write).</summary>
   [Permission("orders:delete", Category = "Orders", Implies = ["orders:write"])]
   OrdersDelete = 2
}
