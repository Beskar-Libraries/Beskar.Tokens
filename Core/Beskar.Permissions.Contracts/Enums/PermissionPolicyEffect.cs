using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Permissions.Contracts.Enums;

/// <summary>
/// Specifies whether a permission policy statement grants or denies permissions.
/// </summary>
[FastEnum]
public enum PermissionPolicyEffect : byte
{
   /// <summary>Grants the associated permission bits.</summary>
   Allow = 0,

   /// <summary>Explicitly denies the associated permission bits with precedence over Allow.</summary>
   Deny = 1
}
