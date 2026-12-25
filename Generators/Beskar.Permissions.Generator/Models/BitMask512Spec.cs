using System.Runtime.CompilerServices;

namespace Beskar.Permissions.Generator.Models;

internal readonly record struct BitMask512Spec(
   ulong Lane0,
   ulong Lane1,
   ulong Lane2,
   ulong Lane3,
   ulong Lane4,
   ulong Lane5,
   ulong Lane6,
   ulong Lane7)
{
   public static BitMask512Spec Empty => default;

   public bool IsEmpty => (Lane0 | Lane1 | Lane2 | Lane3 | Lane4 | Lane5 | Lane6 | Lane7) == 0;

   public static BitMask512Spec FromBit(int bitIndex)
   {
      var lane = bitIndex >> 6;
      var bit = 1UL << (bitIndex & 63);

      return lane switch
      {
         0 => new(bit, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL),
         1 => new(0UL, bit, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL),
         2 => new(0UL, 0UL, bit, 0UL, 0UL, 0UL, 0UL, 0UL),
         3 => new(0UL, 0UL, 0UL, bit, 0UL, 0UL, 0UL, 0UL),
         4 => new(0UL, 0UL, 0UL, 0UL, bit, 0UL, 0UL, 0UL),
         5 => new(0UL, 0UL, 0UL, 0UL, 0UL, bit, 0UL, 0UL),
         6 => new(0UL, 0UL, 0UL, 0UL, 0UL, 0UL, bit, 0UL),
         7 => new(0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, bit),
         _ => Empty
      };
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasBit(int bitIndex)
   {
      var lane = bitIndex >> 6;
      var bit = 1UL << (bitIndex & 63);

      return lane switch
      {
         0 => (Lane0 & bit) != 0,
         1 => (Lane1 & bit) != 0,
         2 => (Lane2 & bit) != 0,
         3 => (Lane3 & bit) != 0,
         4 => (Lane4 & bit) != 0,
         5 => (Lane5 & bit) != 0,
         6 => (Lane6 & bit) != 0,
         7 => (Lane7 & bit) != 0,
         _ => false
      };
   }

   public BitMask512Spec Union(BitMask512Spec other)
      => new(
         Lane0 | other.Lane0,
         Lane1 | other.Lane1,
         Lane2 | other.Lane2,
         Lane3 | other.Lane3,
         Lane4 | other.Lane4,
         Lane5 | other.Lane5,
         Lane6 | other.Lane6,
         Lane7 | other.Lane7);

   public BitMask512Spec Except(BitMask512Spec excluded)
      => new(
         Lane0 & ~excluded.Lane0,
         Lane1 & ~excluded.Lane1,
         Lane2 & ~excluded.Lane2,
         Lane3 & ~excluded.Lane3,
         Lane4 & ~excluded.Lane4,
         Lane5 & ~excluded.Lane5,
         Lane6 & ~excluded.Lane6,
         Lane7 & ~excluded.Lane7);
}
