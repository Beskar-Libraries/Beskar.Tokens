using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Allocation-free, constant-time ARX HChaCha20 and XChaCha20 stream cipher used by PASETO <c>v4.local</c>.
/// </summary>
internal static class XChaCha20
{
   private const uint Const0 = 0x61707865u;
   private const uint Const1 = 0x3320646Eu;
   private const uint Const2 = 0x79622D32u;
   private const uint Const3 = 0x6B206574u;

   public static void HChaCha20(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce16, Span<byte> subkey32)
   {
      Span<uint> state = stackalloc uint[16];

      try
      {
         state[0] = Const0;
         state[1] = Const1;
         state[2] = Const2;
         state[3] = Const3;

         for (var i = 0; i < 8; i++)
         {
            state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(i * 4, 4));
         }

         for (var i = 0; i < 4; i++)
         {
            state[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce16.Slice(i * 4, 4));
         }

         for (var round = 0; round < 10; round++)
         {
            QuarterRound(state, 0, 4, 8, 12);
            QuarterRound(state, 1, 5, 9, 13);
            QuarterRound(state, 2, 6, 10, 14);
            QuarterRound(state, 3, 7, 11, 15);
            QuarterRound(state, 0, 5, 10, 15);
            QuarterRound(state, 1, 6, 11, 12);
            QuarterRound(state, 2, 7, 8, 13);
            QuarterRound(state, 3, 4, 9, 14);
         }

         for (var i = 0; i < 4; i++)
         {
            BinaryPrimitives.WriteUInt32LittleEndian(subkey32.Slice(i * 4, 4), state[i]);
            BinaryPrimitives.WriteUInt32LittleEndian(subkey32.Slice((4 + i) * 4, 4), state[12 + i]);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(state));
      }
   }

   public static void Transform(
      ReadOnlySpan<byte> key32,
      ReadOnlySpan<byte> nonce24,
      ReadOnlySpan<byte> input,
      Span<byte> output,
      ulong initialCounter = 0UL)
   {
      if (key32.Length != 32)
      {
         throw new ArgumentException("XChaCha20 requires a 32-byte key.", nameof(key32));
      }

      if (nonce24.Length != 24)
      {
         throw new ArgumentException("XChaCha20 requires a 24-byte nonce.", nameof(nonce24));
      }

      if (output.Length < input.Length)
      {
         throw new ArgumentException("Destination buffer is smaller than input.", nameof(output));
      }

      if (input.IsEmpty)
      {
         return;
      }

      Span<byte> subkey = stackalloc byte[32];
      Span<uint> initial = stackalloc uint[16];
      Span<uint> working = stackalloc uint[16];
      Span<byte> keystream = stackalloc byte[64];

      try
      {
         HChaCha20(key32, nonce24[..16], subkey);

         initial[0] = Const0;
         initial[1] = Const1;
         initial[2] = Const2;
         initial[3] = Const3;

         for (var i = 0; i < 8; i++)
         {
            initial[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(subkey.Slice(i * 4, 4));
         }

         initial[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce24.Slice(16, 4));
         initial[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce24.Slice(20, 4));

         var counter = initialCounter;
         var offset = 0;

         while (offset < input.Length)
         {
            initial[12] = (uint)counter;
            initial[13] = (uint)(counter >> 32);

            initial.CopyTo(working);

            for (var round = 0; round < 10; round++)
            {
               QuarterRound(working, 0, 4, 8, 12);
               QuarterRound(working, 1, 5, 9, 13);
               QuarterRound(working, 2, 6, 10, 14);
               QuarterRound(working, 3, 7, 11, 15);
               QuarterRound(working, 0, 5, 10, 15);
               QuarterRound(working, 1, 6, 11, 12);
               QuarterRound(working, 2, 7, 8, 13);
               QuarterRound(working, 3, 4, 9, 14);
            }

            for (var i = 0; i < 16; i++)
            {
               BinaryPrimitives.WriteUInt32LittleEndian(keystream.Slice(i * 4, 4), working[i] + initial[i]);
            }

            var blockLen = Math.Min(64, input.Length - offset);

            for (var i = 0; i < blockLen; i++)
            {
               output[offset + i] = (byte)(input[offset + i] ^ keystream[i]);
            }

            offset += blockLen;
            counter++;
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(subkey);
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(initial));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(working));
         CryptographicOperations.ZeroMemory(keystream);
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private static void QuarterRound(Span<uint> s, int a, int b, int c, int d)
   {
      s[a] += s[b];
      s[d] = BitOperations.RotateLeft(s[d] ^ s[a], 16);
      s[c] += s[d];
      s[b] = BitOperations.RotateLeft(s[b] ^ s[c], 12);
      s[a] += s[b];
      s[d] = BitOperations.RotateLeft(s[d] ^ s[a], 8);
      s[c] += s[d];
      s[b] = BitOperations.RotateLeft(s[b] ^ s[c], 7);
   }
}
