using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Auto)]
[PermissionRole("ScaleOp", "scale:low", "scale:high")]
public enum EfScale512Permission : ushort
{
   [Permission("scale:low")]
   Low = 0,

   [Permission("scale:mid")]
   Mid = 255,

   [Permission("scale:hi0", Implies = ["scale:mid"])]
   HighStart = 256,

   [Permission("scale:high", Implies = ["scale:hi0"])]
   HighEnd = 511
}
