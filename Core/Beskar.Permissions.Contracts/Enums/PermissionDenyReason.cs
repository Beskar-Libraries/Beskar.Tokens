using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Permissions.Contracts.Enums;

/// <summary>
/// Categorizes why a permission evaluation denied access.
/// </summary>
[FastEnum]
public enum PermissionDenyReason : byte
{
   /// <summary>Access was granted.</summary>
   None = 0,

   /// <summary>The caller is not authenticated.</summary>
   Unauthenticated = 1,

   /// <summary>One or more required permissions were not granted.</summary>
   MissingPermissions = 2,

   /// <summary>An explicit deny rule overrode an otherwise granted permission.</summary>
   ExplicitlyDenied = 3,

   /// <summary>The credential or API key scope mask attenuated away a required permission.</summary>
   AttenuatedByScope = 4,

   /// <summary>The caller's tenant does not match the target resource tenant.</summary>
   TenantMismatch = 5,

   /// <summary>The operation requires multi-factor authentication.</summary>
   MfaRequired = 6,

   /// <summary>The caller's last multi-factor authentication is older than the required step-up window.</summary>
   MfaExpired = 7,

   /// <summary>A contextual attribute-based access control condition rejected the request.</summary>
   ConditionFailed = 8,

   /// <summary>A forbidden permission bit was present under <see cref="PermissionCheckMode.None"/>.</summary>
   ForbiddenPermissionPresent = 9
}
