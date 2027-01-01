using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Viewer", "orders:read", "billing:read")]
[PermissionRole("Operator", "orders:write", "webhooks:manage", Inherits = ["Viewer"])]
[PermissionRole("Deleter", "orders:delete")]
[PermissionRole("Admin", "*", Denies = ["security:impersonate"])]
public enum SmallAppPermission
{
   [Permission("orders:read", Category = "Orders")]
   OrdersRead = 0,

   [Permission("orders:write", Category = "Orders", Implies = ["orders:read"])]
   OrdersWrite = 1,

   [Permission("orders:delete", Category = "Orders", Implies = ["orders:write"])]
   OrdersDelete = 2,

   [Permission("billing:read", Category = "Billing")]
   BillingRead = 63,

   [Permission("webhooks:manage", Category = "Integrations")]
   WebhooksManage = 64,

   [Permission("security:impersonate", Category = "Security")]
   SecurityImpersonate = 127
}
