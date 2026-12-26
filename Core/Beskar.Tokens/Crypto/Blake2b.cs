using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Allocation-free, constant-time ARX RFC 7693 BLAKE2b hash and keyed MAC implementation used by PASETO <c>v4.local</c>.
/// </summary>
internal static class Blake2b
{
   internal static ReadOnlySpan<ulong> InitialVector => Iv;

   private static readonly ulong[] Iv =
   [
      0x6A09E667F3BCC908UL, 0xBB67AE8584CAA73BUL,
      0x3C6EF372FE94F82BUL, 0xA54FF53A5F1D36F1UL,
      0x510E527FADE682D1UL, 0x9B05688C2B3E6C1FUL,
      0x1F83D9ABFB41BD6BUL, 0x5BE0CD19137E2179UL
   ];

   private static readonly byte[] Sigma =
   [
      0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
      14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3,
      11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4,
      7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8,
      9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13,
      2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9,
      12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11,
      13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10,
      6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5,
      10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0
   ];

   public static void ComputeHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> destination)
   {
      if (destination.Length is < 1 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(destination), "BLAKE2b output length must be between 1 and 64 bytes.");
      }

      if (key.Length > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(key), "BLAKE2b key length must be at most 64 bytes.");
      }

      Span<ulong> h = stackalloc ulong[8];
      Span<byte> block = stackalloc byte[128];
      Span<ulong> m = stackalloc ulong[16];
      Span<ulong> v = stackalloc ulong[16];
      Span<byte> outBlock = stackalloc byte[64];

      try
      {
         Iv.AsSpan().CopyTo(h);
         h[0] ^= 0x0101_0000UL ^ ((ulong)key.Length << 8) ^ (ulong)destination.Length;

         ulong t0 = 0;
         ulong t1 = 0;
         var blockPos = 0;

         if (!key.IsEmpty)
         {
            block.Clear();
            key.CopyTo(block);
            blockPos = 128;
         }

         var dataOffset = 0;

         while (dataOffset < data.Length)
         {
            if (blockPos == 128)
            {
               AddCounter(ref t0, ref t1, 128UL);
               Compress(h, block, m, v, t0, t1, isLast: false);
               blockPos = 0;
            }

            var toCopy = Math.Min(128 - blockPos, data.Length - dataOffset);
            data.Slice(dataOffset, toCopy).CopyTo(block.Slice(blockPos, toCopy));
            blockPos += toCopy;
            dataOffset += toCopy;
         }

         AddCounter(ref t0, ref t1, (ulong)blockPos);

         if (blockPos < 128)
         {
            block[blockPos..].Clear();
         }

         Compress(h, block, m, v, t0, t1, isLast: true);

         for (var i = 0; i < 8; i++)
         {
            BinaryPrimitives.WriteUInt64LittleEndian(outBlock.Slice(i * 8, 8), h[i]);
         }

         outBlock[..destination.Length].CopyTo(destination);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(h));
         CryptographicOperations.ZeroMemory(block);
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(m));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(v));
         CryptographicOperations.ZeroMemory(outBlock);
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   internal static void AddCounter(ref ulong t0, ref ulong t1, ulong inc)
   {
      t0 += inc;

      if (t0 < inc)
      {
         t1++;
      }
   }

   internal static void Compress(
      Span<ulong> h,
      ReadOnlySpan<byte> block,
      Span<ulong> m,
      Span<ulong> v,
      ulong t0,
      ulong t1,
      bool isLast)
   {
      for (var i = 0; i < 16; i++)
      {
         m[i] = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(i * 8, 8));
      }

      for (var i = 0; i < 8; i++)
      {
         v[i] = h[i];
         v[i + 8] = Iv[i];
      }

      v[12] ^= t0;
      v[13] ^= t1;

      if (isLast)
      {
         v[14] = ~v[14];
      }

      var sigma = Sigma;

      for (var round = 0; round < 12; round++)
      {
         var s = (round % 10) * 16;

         Mix(v, 0, 4, 8, 12, m[sigma[s + 0]], m[sigma[s + 1]]);
         Mix(v, 1, 5, 9, 13, m[sigma[s + 2]], m[sigma[s + 3]]);
         Mix(v, 2, 6, 10, 14, m[sigma[s + 4]], m[sigma[s + 5]]);
         Mix(v, 3, 7, 11, 15, m[sigma[s + 6]], m[sigma[s + 7]]);
         Mix(v, 0, 5, 10, 15, m[sigma[s + 8]], m[sigma[s + 9]]);
         Mix(v, 1, 6, 11, 12, m[sigma[s + 10]], m[sigma[s + 11]]);
         Mix(v, 2, 7, 8, 13, m[sigma[s + 12]], m[sigma[s + 13]]);
         Mix(v, 3, 4, 9, 14, m[sigma[s + 14]], m[sigma[s + 15]]);
      }

      for (var i = 0; i < 8; i++)
      {
         h[i] ^= v[i] ^ v[i + 8];
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private static void Mix(Span<ulong> v, int a, int b, int c, int d, ulong x, ulong y)
   {
      v[a] = v[a] + v[b] + x;
      v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
      v[c] = v[c] + v[d];
      v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);
      v[a] = v[a] + v[b] + y;
      v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
      v[c] = v[c] + v[d];
      v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
   }
}
