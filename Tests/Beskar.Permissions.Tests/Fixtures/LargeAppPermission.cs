using Beskar.Permissions.Contracts.Attributes;

namespace Beskar.Permissions.Tests.Fixtures;

[PermissionSet]
[PermissionRole("Super", "*")]
public enum LargeAppPermission
{
   [Permission("a:zero")]
   Bit0 = 0,

   [Permission("a:s63")]
   Bit63 = 63,

   [Permission("b:s64")]
   Bit64 = 64,

   [Permission("b:s127")]
   Bit127 = 127,

   [Permission("c:s128")]
   Bit128 = 128,

   [Permission("c:s191")]
   Bit191 = 191,

   [Permission("d:s192")]
   Bit192 = 192,

   [Permission("d:s255", Implies = ["Bit0", "Bit128"])]
   Bit255 = 255
}
