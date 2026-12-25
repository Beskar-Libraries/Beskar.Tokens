using System.Numerics;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Extended twisted Edwards curve point <c>(X:Y:Z:T)</c> over Ed25519 for RFC 8032 signing and verification.
/// </summary>
internal readonly struct EdwardsPoint25519
{
   public static readonly FieldElement25519 CurveD = ComputeCurveD();
   public static readonly FieldElement25519 Curve2D = CurveD + CurveD;
   public static readonly FieldElement25519 SqrtM1 = ComputeSqrtM1();
   public static readonly EdwardsPoint25519 BasePoint = ComputeBasePoint();

   public readonly FieldElement25519 X;
   public readonly FieldElement25519 Y;
   public readonly FieldElement25519 Z;
   public readonly FieldElement25519 T;

   public static EdwardsPoint25519 Identity => new(
      FieldElement25519.Zero,
      FieldElement25519.One,
      FieldElement25519.One,
      FieldElement25519.Zero);

   public EdwardsPoint25519(FieldElement25519 x, FieldElement25519 y, FieldElement25519 z, FieldElement25519 t)
   {
      X = x;
      Y = y;
      Z = z;
      T = t;
   }

   public EdwardsPoint25519 Add(EdwardsPoint25519 other)
   {
      var a = (Y - X) * (other.Y - other.X);
      var b = (Y + X) * (other.Y + other.X);
      var c = T * Curve2D * other.T;
      var d = (Z + Z) * other.Z;
      var e = b - a;
      var f = d - c;
      var g = d + c;
      var h = b + a;
      return new(e * f, g * h, f * g, e * h);
   }

   public EdwardsPoint25519 Double()
   {
      var a = X.Square();
      var b = Y.Square();
      var c = Z.Square();
      c = c + c;
      var h = a + b;
      var e = h - (X + Y).Square();
      var g = a - b;
      var f = c + g;
      return new(e * f, g * h, f * g, e * h);
   }

   public static EdwardsPoint25519 ConditionalSelect(EdwardsPoint25519 a, EdwardsPoint25519 b, ulong chooseB)
      => new(
         FieldElement25519.ConditionalSelect(a.X, b.X, chooseB),
         FieldElement25519.ConditionalSelect(a.Y, b.Y, chooseB),
         FieldElement25519.ConditionalSelect(a.Z, b.Z, chooseB),
         FieldElement25519.ConditionalSelect(a.T, b.T, chooseB));

   public static EdwardsPoint25519 ScalarMultiplyConstantTime(EdwardsPoint25519 point, ReadOnlySpan<byte> scalar32)
   {
      var acc = Identity;
      var addend = point;

      for (var byteIdx = 0; byteIdx < 32; byteIdx++)
      {
         var b = scalar32[byteIdx];

         for (var bit = 0; bit < 8; bit++)
         {
            var bitSet = (ulong)((b >> bit) & 1);
            var sum = acc.Add(addend);
            acc = ConditionalSelect(acc, sum, bitSet);
            addend = addend.Double();
         }
      }

      return acc;
   }

   public void Encode(Span<byte> destination32)
   {
      var zInv = Z.Invert();
      var x = X * zInv;
      var y = Y * zInv;

      y.ToBytes(destination32);

      if (x.IsNegative())
      {
         destination32[31] |= 0x80;
      }
   }

   public bool IsIdentity()
   {
      return X.IsZero() && (Y - Z).IsZero();
   }

   public bool EqualsPoint(EdwardsPoint25519 other)
   {
      var xDiff = (X * other.Z) - (other.X * Z);
      var yDiff = (Y * other.Z) - (other.Y * Z);
      return xDiff.IsZero() && yDiff.IsZero();
   }

   public static bool TryDecode(ReadOnlySpan<byte> bytes32, out EdwardsPoint25519 point)
   {
      point = Identity;

      if (bytes32.Length != 32)
      {
         return false;
      }

      var expectedSign = (bytes32[31] >> 7) != 0;

      if (!FieldElement25519.TryFromCanonicalBytes(bytes32, out var y))
      {
         return false;
      }

      var y2 = y.Square();
      var u = y2 - FieldElement25519.One;
      var v = (CurveD * y2) + FieldElement25519.One;
      var v3 = v.Square() * v;
      var v7 = v3.Square() * v;
      var x = u * v3 * (u * v7).Pow22523();

      var vx2 = v * x.Square();

      if (!(vx2 - u).IsZero())
      {
         if (!(vx2 + u).IsZero())
         {
            return false;
         }

         x = x * SqrtM1;
      }

      if (x.IsZero())
      {
         if (expectedSign)
         {
            return false;
         }
      }
      else if (x.IsNegative() != expectedSign)
      {
         x = -x;
      }

      point = new(x, y, FieldElement25519.One, x * y);
      return true;
   }

   private static FieldElement25519 FromBigInteger(BigInteger value)
   {
      var p = (BigInteger.One << 255) - 19;
      var normalized = ((value % p) + p) % p;
      Span<byte> bytes = stackalloc byte[32];
      bytes.Clear();
      normalized.TryWriteBytes(bytes, out _, isUnsigned: true, isBigEndian: false);
      return FieldElement25519.FromBytesUnchecked(bytes);
   }

   private static FieldElement25519 ComputeCurveD()
   {
      var p = (BigInteger.One << 255) - 19;
      var inv121666 = BigInteger.ModPow(121666, p - 2, p);
      var d = ((-121665 * inv121666) % p + p) % p;
      return FromBigInteger(d);
   }

   private static FieldElement25519 ComputeSqrtM1()
   {
      var p = (BigInteger.One << 255) - 19;
      var sqrtM1 = BigInteger.ModPow(2, (p - 1) / 4, p);
      return FromBigInteger(sqrtM1);
   }

   private static EdwardsPoint25519 ComputeBasePoint()
   {
      var p = (BigInteger.One << 255) - 19;
      var by = (4 * BigInteger.ModPow(5, p - 2, p)) % p;
      var d = ((-121665 * BigInteger.ModPow(121666, p - 2, p)) % p + p) % p;
      var y2 = (by * by) % p;
      var x2 = ((y2 - 1 + p) * BigInteger.ModPow((d * y2 + 1) % p, p - 2, p)) % p;
      var bx = BigInteger.ModPow(x2, (p + 3) / 8, p);

      if ((bx * bx - x2) % p != 0)
      {
         bx = (bx * BigInteger.ModPow(2, (p - 1) / 4, p)) % p;
      }

      if ((bx & 1) != 0)
      {
         bx = p - bx;
      }

      var fx = FromBigInteger(bx);
      var fy = FromBigInteger(by);
      return new(fx, fy, FieldElement25519.One, fx * fy);
   }
}
