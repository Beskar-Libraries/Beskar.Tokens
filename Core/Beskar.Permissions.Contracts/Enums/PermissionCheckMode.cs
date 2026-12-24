using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Permissions.Contracts.Enums;

/// <summary>
/// Defines how a required permission bitmask is matched against an effective permission bitmask.
/// </summary>
[FastEnum]
public enum PermissionCheckMode : byte
{
   /// <summary>Requires every bit in the required mask to be granted.</summary>
   All = 0,

   /// <summary>Requires at least one bit in the required mask to be granted.</summary>
   Any = 1,

   /// <summary>Requires none of the bits in the forbidden mask to be granted.</summary>
   None = 2
}
