using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.Tests.Fixtures;

[PermissionSet(Width = PermissionMaskWidth.Auto)]
[PermissionRole("CoreViewer", "lane0:start")]
[PermissionRole("CrossHalfOperator", "lane7:max", Denies = ["lane5:mid"])]
public enum Enterprise512Permission : ushort
{
   [Permission("lane0:start")]
   Lane0Start = 0,

   [Permission("lane0:end")]
   Lane0End = 63,

   [Permission("lane1:start")]
   Lane1Start = 64,

   [Permission("lane1:end")]
   Lane1End = 127,

   [Permission("lane2:start")]
   Lane2Start = 128,

   [Permission("lane2:end")]
   Lane2End = 191,

   [Permission("lane3:start")]
   Lane3Start = 192,

   [Permission("lane3:end", Implies = ["lane0:start"])]
   Lane3End = 255,

   [Permission("lane4:start", Implies = ["lane3:end"])]
   Lane4Start = 256,

   [Permission("lane4:end")]
   Lane4End = 319,

   [Permission("lane5:mid")]
   Lane5Mid = 350,

   [Permission("lane6:mid")]
   Lane6Mid = 410,

   [Permission("lane7:start")]
   Lane7Start = 448,

   [Permission("lane7:max", Implies = ["lane4:start"])]
   Lane7Max = 511
}
