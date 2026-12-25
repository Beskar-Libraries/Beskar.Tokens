using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Constant-time 5x51-bit prime-field element over <c>GF(2^255 - 19)</c> using native .NET <see cref="UInt128"/> arithmetic.
/// </summary>
internal readonly struct FieldElement25519
{
   private const ulong Mask51 = (1UL << 51) - 1UL;

   public readonly ulong L0;
   public readonly ulong L1;
   public readonly ulong L2;
   public readonly ulong L3;
   public readonly ulong L4;

   public static FieldElement25519 Zero => new(0, 0, 0, 0, 0);

   public static FieldElement25519 One => new(1, 0, 0, 0, 0);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public FieldElement25519(ulong l0, ulong l1, ulong l2, ulong l3, ulong l4)
   {
      L0 = l0;
      L1 = l1;
      L2 = l2;
      L3 = l3;
      L4 = l4;
   }

   public static FieldElement25519 FromBytesUnchecked(ReadOnlySpan<byte> bytes32)
   {
      var t0 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[0..8]);
      var t1 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[8..16]);
      var t2 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[16..24]);
      var t3 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[24..32]) & 0x7FFF_FFFF_FFFF_FFFFUL;

      var l0 = t0 & Mask51;
      var l1 = ((t0 >> 51) | (t1 << 13)) & Mask51;
      var l2 = ((t1 >> 38) | (t2 << 26)) & Mask51;
      var l3 = ((t2 >> 25) | (t3 << 39)) & Mask51;
      var l4 = (t3 >> 12) & Mask51;
      return new(l0, l1, l2, l3, l4);
   }

   public static bool TryFromCanonicalBytes(ReadOnlySpan<byte> bytes32, out FieldElement25519 element)
   {
      var t0 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[0..8]);
      var t1 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[8..16]);
      var t2 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[16..24]);
      var t3 = BinaryPrimitives.ReadUInt64LittleEndian(bytes32[24..32]) & 0x7FFF_FFFF_FFFF_FFFFUL;

      var isNonCanonical = t3 == 0x7FFF_FFFF_FFFF_FFFFUL
         && t2 == ulong.MaxValue
         && t1 == ulong.MaxValue
         && t0 >= 0xFFFF_FFFF_FFFF_FFEDUL;

      if (isNonCanonical)
      {
         element = Zero;
         return false;
      }

      element = FromBytesUnchecked(bytes32);
      return true;
   }

   public void ToBytes(Span<byte> destination32)
   {
      var r = ReduceCanonical();
      var t0 = r.L0 | (r.L1 << 51);
      var t1 = (r.L1 >> 13) | (r.L2 << 38);
      var t2 = (r.L2 >> 26) | (r.L3 << 25);
      var t3 = (r.L3 >> 39) | (r.L4 << 12);

      BinaryPrimitives.WriteUInt64LittleEndian(destination32[0..8], t0);
      BinaryPrimitives.WriteUInt64LittleEndian(destination32[8..16], t1);
      BinaryPrimitives.WriteUInt64LittleEndian(destination32[16..24], t2);
      BinaryPrimitives.WriteUInt64LittleEndian(destination32[24..32], t3);
   }

   public bool IsNegative()
   {
      var r = ReduceCanonical();
      return (r.L0 & 1UL) != 0;
   }

   public bool IsZero()
   {
      var r = ReduceCanonical();
      return (r.L0 | r.L1 | r.L2 | r.L3 | r.L4) == 0;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static FieldElement25519 ConditionalSelect(FieldElement25519 a, FieldElement25519 b, ulong chooseB)
   {
      var mask = 0UL - (chooseB & 1UL);
      var inv = ~mask;
      return new(
         (a.L0 & inv) | (b.L0 & mask),
         (a.L1 & inv) | (b.L1 & mask),
         (a.L2 & inv) | (b.L2 & mask),
         (a.L3 & inv) | (b.L3 & mask),
         (a.L4 & inv) | (b.L4 & mask));
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static FieldElement25519 operator +(FieldElement25519 a, FieldElement25519 b)
      => CarryReduce(a.L0 + b.L0, a.L1 + b.L1, a.L2 + b.L2, a.L3 + b.L3, a.L4 + b.L4);

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static FieldElement25519 operator -(FieldElement25519 a, FieldElement25519 b)
   {
      const ulong fourP0 = 4UL * ((1UL << 51) - 19UL);
      const ulong fourP1234 = 4UL * ((1UL << 51) - 1UL);
      return CarryReduce(
         (a.L0 + fourP0) - b.L0,
         (a.L1 + fourP1234) - b.L1,
         (a.L2 + fourP1234) - b.L2,
         (a.L3 + fourP1234) - b.L3,
         (a.L4 + fourP1234) - b.L4);
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static FieldElement25519 operator -(FieldElement25519 a)
      => Zero - a;

   public static FieldElement25519 operator *(FieldElement25519 a, FieldElement25519 b)
   {
      var a0 = (UInt128)a.L0;
      var a1 = (UInt128)a.L1;
      var a2 = (UInt128)a.L2;
      var a3 = (UInt128)a.L3;
      var a4 = (UInt128)a.L4;

      var b0 = (UInt128)b.L0;
      var b1 = (UInt128)b.L1;
      var b2 = (UInt128)b.L2;
      var b3 = (UInt128)b.L3;
      var b4 = (UInt128)b.L4;

      var b1x19 = b1 * 19;
      var b2x19 = b2 * 19;
      var b3x19 = b3 * 19;
      var b4x19 = b4 * 19;

      var c0 = (a0 * b0) + (a1 * b4x19) + (a2 * b3x19) + (a3 * b2x19) + (a4 * b1x19);
      var c1 = (a0 * b1) + (a1 * b0) + (a2 * b4x19) + (a3 * b3x19) + (a4 * b2x19);
      var c2 = (a0 * b2) + (a1 * b1) + (a2 * b0) + (a3 * b4x19) + (a4 * b3x19);
      var c3 = (a0 * b3) + (a1 * b2) + (a2 * b1) + (a3 * b0) + (a4 * b4x19);
      var c4 = (a0 * b4) + (a1 * b3) + (a2 * b2) + (a3 * b1) + (a4 * b0);

      var carry = c0 >> 51;
      var r0 = (ulong)c0 & Mask51;
      c1 += carry;
      carry = c1 >> 51;
      var r1 = (ulong)c1 & Mask51;
      c2 += carry;
      carry = c2 >> 51;
      var r2 = (ulong)c2 & Mask51;
      c3 += carry;
      carry = c3 >> 51;
      var r3 = (ulong)c3 & Mask51;
      c4 += carry;
      carry = c4 >> 51;
      var r4 = (ulong)c4 & Mask51;

      r0 += (ulong)carry * 19UL;
      var smallCarry = r0 >> 51;
      r0 &= Mask51;
      r1 += smallCarry;

      return new(r0, r1, r2, r3, r4);
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public FieldElement25519 Square()
      => this * this;

   public FieldElement25519 Invert()
   {
      var t0 = Square();
      var t1 = t0.Square().Square();
      var t2 = this * t1;
      var t3 = t0 * t2;
      var t4 = t3.Square();
      var t5 = t2 * t4;
      var t6 = SquareN(t5, 5);
      var t7 = t6 * t5;
      var t8 = SquareN(t7, 10);
      var t9 = t8 * t7;
      var t10 = SquareN(t9, 20);
      var t11 = t10 * t9;
      var t12 = SquareN(t11, 10);
      var t13 = t12 * t7;
      var t14 = SquareN(t13, 50);
      var t15 = t14 * t13;
      var t16 = SquareN(t15, 100);
      var t17 = t16 * t15;
      var t18 = SquareN(t17, 50);
      var t19 = t18 * t13;
      var t20 = SquareN(t19, 5);
      return t20 * t3;
   }

   public FieldElement25519 Pow22523()
   {
      var t0 = Square();
      var t1 = t0.Square().Square();
      var t2 = this * t1;
      var t3 = t0 * t2;
      var t4 = t3.Square();
      var t5 = t2 * t4;
      var t6 = SquareN(t5, 5);
      var t7 = t6 * t5;
      var t8 = SquareN(t7, 10);
      var t9 = t8 * t7;
      var t10 = SquareN(t9, 20);
      var t11 = t10 * t9;
      var t12 = SquareN(t11, 10);
      var t13 = t12 * t7;
      var t14 = SquareN(t13, 50);
      var t15 = t14 * t13;
      var t16 = SquareN(t15, 100);
      var t17 = t16 * t15;
      var t18 = SquareN(t17, 50);
      var t19 = t18 * t13;
      var t20 = SquareN(t19, 2);
      return t20 * this;
   }

   private static FieldElement25519 SquareN(FieldElement25519 value, int count)
   {
      var acc = value;

      for (var i = 0; i < count; i++)
      {
         acc = acc.Square();
      }

      return acc;
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private static FieldElement25519 CarryReduce(ulong l0, ulong l1, ulong l2, ulong l3, ulong l4)
   {
      var c0 = l0 >> 51;
      l0 &= Mask51;
      l1 += c0;
      var c1 = l1 >> 51;
      l1 &= Mask51;
      l2 += c1;
      var c2 = l2 >> 51;
      l2 &= Mask51;
      l3 += c2;
      var c3 = l3 >> 51;
      l3 &= Mask51;
      l4 += c3;
      var c4 = l4 >> 51;
      l4 &= Mask51;
      l0 += c4 * 19UL;
      var c5 = l0 >> 51;
      l0 &= Mask51;
      l1 += c5;
      return new(l0, l1, l2, l3, l4);
   }

   private FieldElement25519 ReduceCanonical()
   {
      var r = CarryReduce(L0, L1, L2, L3, L4);
      r = CarryReduce(r.L0, r.L1, r.L2, r.L3, r.L4);

      var q = (r.L0 + 19UL) >> 51;
      q = (r.L1 + q) >> 51;
      q = (r.L2 + q) >> 51;
      q = (r.L3 + q) >> 51;
      q = (r.L4 + q) >> 51;

      var s0 = r.L0 + (19UL * q);
      var c0 = s0 >> 51;
      s0 &= Mask51;
      var s1 = r.L1 + c0;
      var c1 = s1 >> 51;
      s1 &= Mask51;
      var s2 = r.L2 + c1;
      var c2 = s2 >> 51;
      s2 &= Mask51;
      var s3 = r.L3 + c2;
      var c3 = s3 >> 51;
      s3 &= Mask51;
      var s4 = (r.L4 + c3) & Mask51;

      return new(s0, s1, s2, s3, s4);
   }
}
