using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.Benchmarks;

/// <summary>
/// 128-bit permission set used for O(1), 0-byte authorization benchmarks.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Operator", "orders:write", "billing:read", "webhooks:manage")]
public enum BenchmarkPermission
{
   /// <summary>Read orders.</summary>
   [Permission("orders:read")]
   OrdersRead = 0,

   /// <summary>Write orders (implies orders:read).</summary>
   [Permission("orders:write", Implies = ["orders:read"])]
   OrdersWrite = 1,

   /// <summary>Delete orders (implies orders:write).</summary>
   [Permission("orders:delete", Implies = ["orders:write"])]
   OrdersDelete = 2,

   /// <summary>Read billing statements.</summary>
   [Permission("billing:read")]
   BillingRead = 32,

   /// <summary>Manage outbound webhooks.</summary>
   [Permission("webhooks:manage")]
   WebhooksManage = 64,

   /// <summary>Manage security keys.</summary>
   [Permission("security:keys")]
   SecurityKeys = 127
}
