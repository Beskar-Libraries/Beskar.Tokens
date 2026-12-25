using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.Demo;

/// <summary>
/// Sample enterprise permission catalog compiled at build time onto <c>Beskar.Memory.Flags.Flags128</c>.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Viewer", "orders:read", "billing:read", Description = "Read-only observer")]
[PermissionRole("Operator", "orders:write", "webhooks:manage", Inherits = ["Viewer"], Description = "Standard operations staff")]
[PermissionRole("Admin", "*", Denies = ["security:impersonate"], Description = "Tenant administrator without impersonation")]
[PermissionRole("SuperAdmin", "*", Description = "Unrestricted platform administrator")]
public enum PlatformPermission
{
   /// <summary>Read orders.</summary>
   [Permission("orders:read", Category = "Orders", Description = "View order records")]
   OrdersRead = 0,

   /// <summary>Create and update orders (transitively implies orders:read).</summary>
   [Permission("orders:write", Category = "Orders", Implies = ["orders:read"], Description = "Create and modify orders")]
   OrdersWrite = 1,

   /// <summary>Delete orders (transitively implies orders:write and orders:read).</summary>
   [Permission("orders:delete", Category = "Orders", Implies = ["orders:write"], Description = "Delete orders")]
   OrdersDelete = 2,

   /// <summary>Read billing statements.</summary>
   [Permission("billing:read", Category = "Billing")]
   BillingRead = 10,

   /// <summary>Issue refunds (implies billing:read).</summary>
   [Permission("billing:refund", Category = "Billing", Implies = ["billing:read"])]
   BillingRefund = 11,

   /// <summary>Manage outbound webhooks.</summary>
   [Permission("webhooks:manage", Category = "Integrations")]
   WebhooksManage = 64,

   /// <summary>Manage API keys.</summary>
   [Permission("security:keys", Category = "Security")]
   SecurityKeys = 100,

   /// <summary>Impersonate tenant users (sensitive high-privilege action).</summary>
   [Permission("security:impersonate", Category = "Security")]
   SecurityImpersonate = 127
}
