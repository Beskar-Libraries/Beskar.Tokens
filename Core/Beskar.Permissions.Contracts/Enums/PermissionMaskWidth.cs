using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Permissions.Contracts.Enums;

/// <summary>
/// Selects the underlying <c>Beskar.Memory</c> bitset storage width for a compiled permission set.
/// </summary>
[FastEnum]
public enum PermissionMaskWidth : byte
{
   /// <summary>Selects <c>Flags128</c> up to 128 permissions, <c>Flags256</c> for 129 to 256, and <c>PermissionMask512</c> for 257 to 512.</summary>
   Auto = 0,

   /// <summary>Forces 128-bit storage backed by <c>Beskar.Memory.Flags.Flags128</c>.</summary>
   Bits128 = 1,

   /// <summary>Forces 256-bit storage backed by <c>Beskar.Memory.Flags.Flags256</c>.</summary>
   Bits256 = 2,

   /// <summary>Forces 512-bit storage backed by a high/low pair of <c>Beskar.Memory.Flags.Flags256</c>.</summary>
   Bits512 = 3
}
