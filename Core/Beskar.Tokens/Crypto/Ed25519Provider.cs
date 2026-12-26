using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Beskar.Tokens.Contracts.Interfaces;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Pure RFC 8032 Ed25519 signature provider with constant-time scalar multiplication, strict canonical point/scalar checks,
/// small-order public key rejection, and zeroization of all sensitive buffers.
/// </summary>
public sealed class Ed25519Provider : IEd25519Provider
{
   private const ulong L0 = 0x5812631A5CF5D3EDUL;
   private const ulong L1 = 0x14DEF9DEA2F79CD6UL;
   private const ulong L2 = 0x0000000000000000UL;
   private const ulong L3 = 0x1000000000000000UL;

   /// <summary>Gets the shared default <see cref="Ed25519Provider"/> instance.</summary>
   public static Ed25519Provider Instance { get; } = new();

   /// <inheritdoc />
   public void DerivePublicKey(ReadOnlySpan<byte> seed32, Span<byte> publicKey32)
   {
      if (seed32.Length != 32)
      {
         throw new ArgumentException("Ed25519 private seed must be exactly 32 bytes.", nameof(seed32));
      }

      if (publicKey32.Length < 32)
      {
         throw new ArgumentException("Destination public key buffer must be at least 32 bytes.", nameof(publicKey32));
      }

      Span<byte> digest = stackalloc byte[64];

      try
      {
         SHA512.HashData(seed32, digest);
         ClampScalar(digest[..32]);

         var point = EdwardsPoint25519.ScalarMultiplyConstantTime(EdwardsPoint25519.BasePoint, digest[..32]);
         point.Encode(publicKey32[..32]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(digest);
      }
   }

   /// <inheritdoc />
   public void Sign(
      ReadOnlySpan<byte> seed32,
      ReadOnlySpan<byte> message,
      Span<byte> signature64)
      => SignCore(seed32, expectedPublicKey32: default, verifyExpectedPublicKey: false, message, signature64);

   /// <inheritdoc />
   public void Sign(
      ReadOnlySpan<byte> seed32,
      ReadOnlySpan<byte> publicKey32,
      ReadOnlySpan<byte> message,
      Span<byte> signature64)
   {
      if (publicKey32.Length != 32)
      {
         throw new ArgumentException("Ed25519 public key must be exactly 32 bytes.", nameof(publicKey32));
      }

      SignCore(seed32, publicKey32, verifyExpectedPublicKey: true, message, signature64);
   }

   private static void SignCore(
      ReadOnlySpan<byte> seed32,
      ReadOnlySpan<byte> expectedPublicKey32,
      bool verifyExpectedPublicKey,
      ReadOnlySpan<byte> message,
      Span<byte> signature64)
   {
      if (seed32.Length != 32)
      {
         throw new ArgumentException("Ed25519 private seed must be exactly 32 bytes.", nameof(seed32));
      }

      if (signature64.Length < 64)
      {
         throw new ArgumentException("Signature destination must be at least 64 bytes.", nameof(signature64));
      }

      Span<byte> az = stackalloc byte[64];
      Span<byte> derivedPublicKey = stackalloc byte[32];
      Span<byte> rHash = stackalloc byte[64];
      Span<byte> rScalar = stackalloc byte[32];
      Span<byte> kHash = stackalloc byte[64];
      Span<byte> kScalar = stackalloc byte[32];
      Span<byte> rEncoded = stackalloc byte[32];

      try
      {
         SHA512.HashData(seed32, az);
         ClampScalar(az[..32]);

         var pubPoint = EdwardsPoint25519.ScalarMultiplyConstantTime(EdwardsPoint25519.BasePoint, az[..32]);
         pubPoint.Encode(derivedPublicKey);

         if (verifyExpectedPublicKey && !CryptographicOperations.FixedTimeEquals(derivedPublicKey, expectedPublicKey32))
         {
            throw new ArgumentException("Ed25519 public key does not match the provided private seed.", nameof(expectedPublicKey32));
         }

         using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
         {
            hasher.AppendData(az[32..64]);
            hasher.AppendData(message);
            hasher.GetHashAndReset(rHash);
         }

         ReduceScalarModL(rHash, rScalar);

         var rPoint = EdwardsPoint25519.ScalarMultiplyConstantTime(EdwardsPoint25519.BasePoint, rScalar);
         rPoint.Encode(rEncoded);

         using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
         {
            hasher.AppendData(rEncoded);
            hasher.AppendData(derivedPublicKey);
            hasher.AppendData(message);
            hasher.GetHashAndReset(kHash);
         }

         ReduceScalarModL(kHash, kScalar);

         rEncoded.CopyTo(signature64[..32]);
         ComputeS(rScalar, kScalar, az[..32], signature64[32..64]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(az);
         CryptographicOperations.ZeroMemory(derivedPublicKey);
         CryptographicOperations.ZeroMemory(rHash);
         CryptographicOperations.ZeroMemory(rScalar);
         CryptographicOperations.ZeroMemory(kHash);
         CryptographicOperations.ZeroMemory(kScalar);
         CryptographicOperations.ZeroMemory(rEncoded);
      }
   }

   /// <inheritdoc />
   public bool Verify(ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64)
   {
      if (publicKey32.Length != 32 || signature64.Length != 64)
      {
         return false;
      }

      var rBytes = signature64[..32];
      var sBytes = signature64[32..64];

      if (!IsScalarCanonical(sBytes))
      {
         return false;
      }

      if (!EdwardsPoint25519.TryDecode(publicKey32, out var aPoint))
      {
         return false;
      }

      if (IsSmallOrderPoint(aPoint))
      {
         return false;
      }

      if (!EdwardsPoint25519.TryDecode(rBytes, out var rPoint))
      {
         return false;
      }

      Span<byte> kHash = stackalloc byte[64];
      Span<byte> kScalar = stackalloc byte[32];

      try
      {
         using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
         {
            hasher.AppendData(rBytes);
            hasher.AppendData(publicKey32);
            hasher.AppendData(message);
            hasher.GetHashAndReset(kHash);
         }

         ReduceScalarModL(kHash, kScalar);

         var lhs = EdwardsPoint25519.ScalarMultiplyConstantTime(EdwardsPoint25519.BasePoint, sBytes);
         var kA = EdwardsPoint25519.ScalarMultiplyConstantTime(aPoint, kScalar);
         var rhs = rPoint.Add(kA);
         return lhs.EqualsPoint(rhs);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(kHash);
         CryptographicOperations.ZeroMemory(kScalar);
      }
   }

   internal static bool IsSmallOrderPoint(EdwardsPoint25519 point)
   {
      var p8 = point.Double().Double().Double();
      return p8.IsIdentity();
   }

   private static void ClampScalar(Span<byte> scalar32)
   {
      scalar32[0] &= 248;
      scalar32[31] &= 127;
      scalar32[31] |= 64;
   }

   private static bool IsScalarCanonical(ReadOnlySpan<byte> scalar32)
   {
      var s0 = BinaryPrimitives.ReadUInt64LittleEndian(scalar32[0..8]);
      var s1 = BinaryPrimitives.ReadUInt64LittleEndian(scalar32[8..16]);
      var s2 = BinaryPrimitives.ReadUInt64LittleEndian(scalar32[16..24]);
      var s3 = BinaryPrimitives.ReadUInt64LittleEndian(scalar32[24..32]);

      if (s3 != L3)
      {
         return s3 < L3;
      }

      if (s2 != L2)
      {
         return s2 < L2;
      }

      if (s1 != L1)
      {
         return s1 < L1;
      }

      return s0 < L0;
   }

   private static void ComputeS(
      ReadOnlySpan<byte> r32,
      ReadOnlySpan<byte> k32,
      ReadOnlySpan<byte> a32,
      Span<byte> sOut32)
   {
      Span<ulong> kLimbs = stackalloc ulong[4];
      Span<ulong> aLimbs = stackalloc ulong[4];
      Span<ulong> product = stackalloc ulong[9];

      try
      {
         for (var i = 0; i < 4; i++)
         {
            kLimbs[i] = BinaryPrimitives.ReadUInt64LittleEndian(k32.Slice(i * 8, 8));
            aLimbs[i] = BinaryPrimitives.ReadUInt64LittleEndian(a32.Slice(i * 8, 8));
         }

         product.Clear();

         for (var i = 0; i < 4; i++)
         {
            UInt128 carry = 0;

            for (var j = 0; j < 4; j++)
            {
               var sum = (UInt128)product[i + j] + ((UInt128)kLimbs[i] * aLimbs[j]) + carry;
               product[i + j] = (ulong)sum;
               carry = sum >> 64;
            }

            product[i + 4] = (ulong)carry;
         }

         UInt128 addCarry = 0;

         for (var i = 0; i < 4; i++)
         {
            var rLimb = BinaryPrimitives.ReadUInt64LittleEndian(r32.Slice(i * 8, 8));
            var sum = (UInt128)product[i] + rLimb + addCarry;
            product[i] = (ulong)sum;
            addCarry = sum >> 64;
         }

         for (var i = 4; i < 9; i++)
         {
            var sum = (UInt128)product[i] + addCarry;
            product[i] = (ulong)sum;
            addCarry = sum >> 64;
         }

         Reduce9LimbsModL(product, sOut32);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(kLimbs));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(aLimbs));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(product));
      }
   }

   private static void ReduceScalarModL(ReadOnlySpan<byte> input64, Span<byte> output32)
   {
      Span<ulong> limbs = stackalloc ulong[9];

      try
      {
         for (var i = 0; i < 8; i++)
         {
            limbs[i] = BinaryPrimitives.ReadUInt64LittleEndian(input64.Slice(i * 8, 8));
         }

         limbs[8] = 0;
         Reduce9LimbsModL(limbs, output32);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(limbs));
      }
   }

   private static void Reduce9LimbsModL(Span<ulong> x, Span<byte> output32)
   {
      Span<ulong> shifted = stackalloc ulong[9];
      Span<ulong> diff = stackalloc ulong[9];

      try
      {
         for (var shift = 260; shift >= 0; shift--)
         {
            shifted.Clear();
            var wordShift = shift >> 6;
            var bitShift = shift & 63;

            WriteShiftedLimb(shifted, wordShift + 0, bitShift, L0);
            WriteShiftedLimb(shifted, wordShift + 1, bitShift, L1);
            WriteShiftedLimb(shifted, wordShift + 2, bitShift, L2);
            WriteShiftedLimb(shifted, wordShift + 3, bitShift, L3);

            ulong borrow = 0;

            for (var i = 0; i < 9; i++)
            {
               var xi = x[i];
               var si = shifted[i];
               var sub1 = xi - si;
               var b1 = xi < si ? 1UL : 0UL;
               var sub2 = sub1 - borrow;
               var b2 = sub1 < borrow ? 1UL : 0UL;
               diff[i] = sub2;
               borrow = b1 | b2;
            }

            var keepDiffMask = borrow - 1UL;
            var keepOldMask = ~keepDiffMask;

            for (var i = 0; i < 9; i++)
            {
               x[i] = (diff[i] & keepDiffMask) | (x[i] & keepOldMask);
            }
         }

         for (var i = 0; i < 4; i++)
         {
            BinaryPrimitives.WriteUInt64LittleEndian(output32.Slice(i * 8, 8), x[i]);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(shifted));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(diff));
      }
   }

   private static void WriteShiftedLimb(Span<ulong> target, int wordIndex, int bitShift, ulong value)
   {
      if (value == 0)
      {
         return;
      }

      if (wordIndex < target.Length)
      {
         target[wordIndex] |= value << bitShift;
      }

      if (bitShift != 0 && wordIndex + 1 < target.Length)
      {
         target[wordIndex + 1] |= value >> (64 - bitShift);
      }
   }
}
