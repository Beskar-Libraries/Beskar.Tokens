using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Zero-dependency, NativeAOT-safe, SIMD-accelerated RFC 9106 Argon2 (<c>Argon2id</c>, <c>Argon2i</c>, <c>Argon2d</c>)
/// v1.3 (<c>0x13</c>) memory-hard key derivation engine using pooled and deterministically zeroized memory blocks.
/// </summary>
internal static class Argon2
{
   internal const uint Version13 = 0x13;
   private const int SyncPoints = 4;
   private const int BlockUlongs = 128;
   private const int BlockBytes = 1024;
   private const int AddressesInBlock = 128;

   public static void DeriveKey(
      Argon2Type type,
      ReadOnlySpan<byte> password,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> secret,
      ReadOnlySpan<byte> associatedData,
      int iterations,
      int memorySizeKiB,
      int parallelism,
      Span<byte> destination)
   {
      ValidateParameters(salt.Length, iterations, memorySizeKiB, parallelism, destination.Length);

      var lanes = parallelism;
      var memoryBlocks = (memorySizeKiB / (SyncPoints * lanes)) * (SyncPoints * lanes);
      var laneLength = memoryBlocks / lanes;
      var segmentLength = laneLength / SyncPoints;
      var totalUlongs = memoryBlocks * BlockUlongs;

      var memoryArray = ArrayPool<ulong>.Shared.Rent(totalUlongs);
      Span<byte> h0 = stackalloc byte[64];

      try
      {
         ComputeInitialHash(
            type,
            password,
            salt,
            secret,
            associatedData,
            iterations,
            memorySizeKiB,
            lanes,
            destination.Length,
            h0);

         InitializeFirstTwoBlocks(memoryArray, lanes, laneLength, h0);

         for (var pass = 0; pass < iterations; pass++)
         {
            for (var slice = 0; slice < SyncPoints; slice++)
            {
               if (lanes == 1)
               {
                  FillSegment(memoryArray, type, pass, lane: 0, slice, lanes, memoryBlocks, laneLength, segmentLength, iterations);
               }
               else
               {
                  var currentPass = pass;
                  var currentSlice = slice;
                  Parallel.For(0, lanes, lane =>
                     FillSegment(memoryArray, type, currentPass, lane, currentSlice, lanes, memoryBlocks, laneLength, segmentLength, iterations));
               }
            }
         }

         FinalizeHash(memoryArray, lanes, laneLength, destination);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(h0);
         Array.Clear(memoryArray, 0, totalUlongs);
         ArrayPool<ulong>.Shared.Return(memoryArray, clearArray: false);
      }
   }

   private static void ValidateParameters(int saltLength, int iterations, int memorySizeKiB, int parallelism, int tagLength)
   {
      if (saltLength < 8)
      {
         throw new ArgumentOutOfRangeException(nameof(saltLength), "Argon2 salt must be at least 8 bytes.");
      }

      if (iterations < 1)
      {
         throw new ArgumentOutOfRangeException(nameof(iterations), "Argon2 iterations must be at least 1.");
      }

      if (parallelism is < 1 or > 0x00FF_FFFF)
      {
         throw new ArgumentOutOfRangeException(nameof(parallelism), "Argon2 parallelism must be between 1 and 16,777,215.");
      }

      if (memorySizeKiB < 8L * parallelism)
      {
         throw new ArgumentOutOfRangeException(nameof(memorySizeKiB), "Argon2 memory cost must be at least 8 * parallelism KiB.");
      }

      if (memorySizeKiB > Array.MaxLength / BlockUlongs)
      {
         throw new ArgumentOutOfRangeException(nameof(memorySizeKiB), "Argon2 memory cost exceeds maximum addressable buffer size.");
      }

      if (tagLength < 4)
      {
         throw new ArgumentOutOfRangeException(nameof(tagLength), "Argon2 output length must be at least 4 bytes.");
      }
   }

   private static void ComputeInitialHash(
      Argon2Type type,
      ReadOnlySpan<byte> password,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> secret,
      ReadOnlySpan<byte> associatedData,
      int iterations,
      int memorySizeKiB,
      int lanes,
      int tagLength,
      Span<byte> h0)
   {
      Span<ulong> h = stackalloc ulong[8];
      Span<byte> block = stackalloc byte[128];
      Span<ulong> m = stackalloc ulong[16];
      Span<ulong> v = stackalloc ulong[16];

      var state = new Blake2bIncrementalState(64, h, block, m, v);
      state.UpdateUInt32LittleEndian((uint)lanes);
      state.UpdateUInt32LittleEndian((uint)tagLength);
      state.UpdateUInt32LittleEndian((uint)memorySizeKiB);
      state.UpdateUInt32LittleEndian((uint)iterations);
      state.UpdateUInt32LittleEndian(Version13);
      state.UpdateUInt32LittleEndian((uint)type);
      state.UpdateUInt32LittleEndian((uint)password.Length);
      state.Update(password);
      state.UpdateUInt32LittleEndian((uint)salt.Length);
      state.Update(salt);
      state.UpdateUInt32LittleEndian((uint)secret.Length);
      state.Update(secret);
      state.UpdateUInt32LittleEndian((uint)associatedData.Length);
      state.Update(associatedData);
      state.FinalizeTo(h0);
   }

   private static void InitializeFirstTwoBlocks(ulong[] memoryArray, int lanes, int laneLength, ReadOnlySpan<byte> h0)
   {
      Span<byte> seedInput = stackalloc byte[72];
      Span<byte> blockBytes = stackalloc byte[BlockBytes];

      try
      {
         h0.CopyTo(seedInput);

         for (var lane = 0; lane < lanes; lane++)
         {
            BinaryPrimitives.WriteUInt32LittleEndian(seedInput.Slice(68, 4), (uint)lane);

            BinaryPrimitives.WriteUInt32LittleEndian(seedInput.Slice(64, 4), 0U);
            HashVariableLength(seedInput, blockBytes);
            LoadBlockLittleEndian(blockBytes, memoryArray.AsSpan((lane * laneLength) * BlockUlongs, BlockUlongs));

            BinaryPrimitives.WriteUInt32LittleEndian(seedInput.Slice(64, 4), 1U);
            HashVariableLength(seedInput, blockBytes);
            LoadBlockLittleEndian(blockBytes, memoryArray.AsSpan(((lane * laneLength) + 1) * BlockUlongs, BlockUlongs));
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(seedInput);
         CryptographicOperations.ZeroMemory(blockBytes);
      }
   }

   private static void FinalizeHash(ulong[] memoryArray, int lanes, int laneLength, Span<byte> destination)
   {
      Span<ulong> finalBlock = stackalloc ulong[BlockUlongs];
      Span<byte> finalBlockBytes = stackalloc byte[BlockBytes];

      try
      {
         var lane0Last = memoryArray.AsSpan((laneLength - 1) * BlockUlongs, BlockUlongs);
         lane0Last.CopyTo(finalBlock);

         for (var lane = 1; lane < lanes; lane++)
         {
            var laneLast = memoryArray.AsSpan(((lane * laneLength) + laneLength - 1) * BlockUlongs, BlockUlongs);
            XorInPlace(finalBlock, laneLast);
         }

         StoreBlockLittleEndian(finalBlock, finalBlockBytes);
         HashVariableLength(finalBlockBytes, destination);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(finalBlock));
         CryptographicOperations.ZeroMemory(finalBlockBytes);
      }
   }

   private static void HashVariableLength(ReadOnlySpan<byte> input, Span<byte> output)
   {
      var outLen = output.Length;
      Span<ulong> h = stackalloc ulong[8];
      Span<byte> block = stackalloc byte[128];
      Span<ulong> m = stackalloc ulong[16];
      Span<ulong> v = stackalloc ulong[16];

      if (outLen <= 64)
      {
         var state = new Blake2bIncrementalState(outLen, h, block, m, v);
         state.UpdateUInt32LittleEndian((uint)outLen);
         state.Update(input);
         state.FinalizeTo(output);
         return;
      }

      Span<byte> vPrev = stackalloc byte[64];
      Span<byte> vNext = stackalloc byte[64];

      try
      {
         var initial = new Blake2bIncrementalState(64, h, block, m, v);
         initial.UpdateUInt32LittleEndian((uint)outLen);
         initial.Update(input);
         initial.FinalizeTo(vPrev);

         vPrev[..32].CopyTo(output[..32]);
         var written = 32;
         var remaining = outLen - 32;

         while (remaining > 64)
         {
            Blake2b.ComputeHash([], vPrev, vNext);
            vNext[..32].CopyTo(output.Slice(written, 32));
            vNext.CopyTo(vPrev);
            written += 32;
            remaining -= 32;
         }

         Blake2b.ComputeHash([], vPrev, output.Slice(written, remaining));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(vPrev);
         CryptographicOperations.ZeroMemory(vNext);
      }
   }

   private static void FillSegment(
      ulong[] memoryArray,
      Argon2Type type,
      int pass,
      int lane,
      int slice,
      int lanes,
      int memoryBlocks,
      int laneLength,
      int segmentLength,
      int iterations)
   {
      var dataIndependent = type == Argon2Type.Argon2i
         || (type == Argon2Type.Argon2id && pass == 0 && slice < SyncPoints / 2);

      Span<ulong> scratchR = stackalloc ulong[BlockUlongs];
      Span<ulong> scratchZ = stackalloc ulong[BlockUlongs];
      Span<ulong> addressBlock = stackalloc ulong[BlockUlongs];
      Span<ulong> inputBlock = stackalloc ulong[BlockUlongs];
      Span<ulong> zeroBlock = stackalloc ulong[BlockUlongs];
      Span<ulong> tempBlock = stackalloc ulong[BlockUlongs];

      try
      {
         var startingIndex = 0;

         if (dataIndependent)
         {
            zeroBlock.Clear();
            inputBlock.Clear();
            inputBlock[0] = (ulong)pass;
            inputBlock[1] = (ulong)lane;
            inputBlock[2] = (ulong)slice;
            inputBlock[3] = (ulong)memoryBlocks;
            inputBlock[4] = (ulong)iterations;
            inputBlock[5] = (ulong)type;
         }

         if (pass == 0 && slice == 0)
         {
            startingIndex = 2;

            if (dataIndependent)
            {
               NextAddresses(addressBlock, inputBlock, zeroBlock, tempBlock, scratchR, scratchZ);
            }
         }

         var laneBase = lane * laneLength;
         var sliceBase = slice * segmentLength;
         var xorDest = pass > 0;

         for (var index = startingIndex; index < segmentLength; index++)
         {
            var laneOffset = sliceBase + index;
            var prevLaneOffset = laneOffset == 0 ? laneLength - 1 : laneOffset - 1;
            var prevBlockStart = (laneBase + prevLaneOffset) * BlockUlongs;
            var currBlockStart = (laneBase + laneOffset) * BlockUlongs;

            ulong pseudoRand;

            if (dataIndependent)
            {
               var addrIdx = index % AddressesInBlock;

               if (addrIdx == 0)
               {
                  NextAddresses(addressBlock, inputBlock, zeroBlock, tempBlock, scratchR, scratchZ);
               }

               pseudoRand = addressBlock[addrIdx];
            }
            else
            {
               pseudoRand = memoryArray[prevBlockStart];
            }

            var j1 = (uint)pseudoRand;
            var j2 = (uint)(pseudoRand >> 32);
            var refLane = (pass == 0 && slice == 0) ? lane : (int)(j2 % (uint)lanes);
            var refIndex = ComputeRefIndex(pass, slice, index, segmentLength, laneLength, refLane == lane, j1);
            var refBlockStart = ((refLane * laneLength) + refIndex) * BlockUlongs;

            CompressBlock(
               memoryArray.AsSpan(prevBlockStart, BlockUlongs),
               memoryArray.AsSpan(refBlockStart, BlockUlongs),
               memoryArray.AsSpan(currBlockStart, BlockUlongs),
               xorDest,
               scratchR,
               scratchZ);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(scratchR));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(scratchZ));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(addressBlock));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(inputBlock));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(tempBlock));
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private static int ComputeRefIndex(
      int pass,
      int slice,
      int index,
      int segmentLength,
      int laneLength,
      bool sameLane,
      uint j1)
   {
      int refAreaSize;

      if (pass == 0)
      {
         if (slice == 0)
         {
            refAreaSize = index - 1;
         }
         else if (sameLane)
         {
            refAreaSize = (slice * segmentLength) + index - 1;
         }
         else
         {
            refAreaSize = (slice * segmentLength) + (index == 0 ? -1 : 0);
         }
      }
      else if (sameLane)
      {
         refAreaSize = laneLength - segmentLength + index - 1;
      }
      else
      {
         refAreaSize = laneLength - segmentLength + (index == 0 ? -1 : 0);
      }

      var relPos = (ulong)j1;
      relPos = (relPos * relPos) >> 32;
      relPos = (ulong)refAreaSize - 1UL - (((ulong)refAreaSize * relPos) >> 32);

      var startPos = pass != 0
         ? (slice == SyncPoints - 1 ? 0 : (slice + 1) * segmentLength)
         : 0;

      return (int)(((ulong)startPos + relPos) % (ulong)laneLength);
   }

   private static void NextAddresses(
      Span<ulong> addressBlock,
      Span<ulong> inputBlock,
      ReadOnlySpan<ulong> zeroBlock,
      Span<ulong> tempBlock,
      Span<ulong> scratchR,
      Span<ulong> scratchZ)
   {
      inputBlock[6]++;
      CompressBlock(zeroBlock, inputBlock, tempBlock, xorDestination: false, scratchR, scratchZ);
      CompressBlock(zeroBlock, tempBlock, addressBlock, xorDestination: false, scratchR, scratchZ);
   }

   private static void CompressBlock(
      ReadOnlySpan<ulong> x,
      ReadOnlySpan<ulong> y,
      Span<ulong> destination,
      bool xorDestination,
      Span<ulong> r,
      Span<ulong> z)
   {
      if (Vector.IsHardwareAccelerated && Vector<ulong>.Count <= BlockUlongs)
      {
         var vecWidth = Vector<ulong>.Count;

         for (var i = 0; i < BlockUlongs; i += vecWidth)
         {
            var xVec = new Vector<ulong>(x.Slice(i, vecWidth));
            var yVec = new Vector<ulong>(y.Slice(i, vecWidth));
            var rVec = xVec ^ yVec;
            rVec.CopyTo(r.Slice(i, vecWidth));
            rVec.CopyTo(z.Slice(i, vecWidth));
         }
      }
      else
      {
         for (var i = 0; i < BlockUlongs; i++)
         {
            var v = x[i] ^ y[i];
            r[i] = v;
            z[i] = v;
         }
      }

      for (var row = 0; row < 8; row++)
      {
         var b = row * 16;
         Permute(
            ref z[b + 0],  ref z[b + 1],  ref z[b + 2],  ref z[b + 3],
            ref z[b + 4],  ref z[b + 5],  ref z[b + 6],  ref z[b + 7],
            ref z[b + 8],  ref z[b + 9],  ref z[b + 10], ref z[b + 11],
            ref z[b + 12], ref z[b + 13], ref z[b + 14], ref z[b + 15]);
      }

      for (var col = 0; col < 8; col++)
      {
         var c = col * 2;
         Permute(
            ref z[c + 0],   ref z[c + 1],   ref z[c + 16],  ref z[c + 17],
            ref z[c + 32],  ref z[c + 33],  ref z[c + 48],  ref z[c + 49],
            ref z[c + 64],  ref z[c + 65],  ref z[c + 80],  ref z[c + 81],
            ref z[c + 96],  ref z[c + 97],  ref z[c + 112], ref z[c + 113]);
      }

      if (Vector.IsHardwareAccelerated && Vector<ulong>.Count <= BlockUlongs)
      {
         var vecWidth = Vector<ulong>.Count;

         if (xorDestination)
         {
            for (var i = 0; i < BlockUlongs; i += vecWidth)
            {
               var rVec = new Vector<ulong>(r.Slice(i, vecWidth));
               var zVec = new Vector<ulong>(z.Slice(i, vecWidth));
               var dVec = new Vector<ulong>(destination.Slice(i, vecWidth));
               (dVec ^ zVec ^ rVec).CopyTo(destination.Slice(i, vecWidth));
            }
         }
         else
         {
            for (var i = 0; i < BlockUlongs; i += vecWidth)
            {
               var rVec = new Vector<ulong>(r.Slice(i, vecWidth));
               var zVec = new Vector<ulong>(z.Slice(i, vecWidth));
               (zVec ^ rVec).CopyTo(destination.Slice(i, vecWidth));
            }
         }
      }
      else if (xorDestination)
      {
         for (var i = 0; i < BlockUlongs; i++)
         {
            destination[i] ^= z[i] ^ r[i];
         }
      }
      else
      {
         for (var i = 0; i < BlockUlongs; i++)
         {
            destination[i] = z[i] ^ r[i];
         }
      }
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private static void Permute(
      ref ulong v0,  ref ulong v1,  ref ulong v2,  ref ulong v3,
      ref ulong v4,  ref ulong v5,  ref ulong v6,  ref ulong v7,
      ref ulong v8,  ref ulong v9,  ref ulong v10, ref ulong v11,
      ref ulong v12, ref ulong v13, ref ulong v14, ref ulong v15)
   {
      BlaMka(ref v0, ref v4, ref v8,  ref v12);
      BlaMka(ref v1, ref v5, ref v9,  ref v13);
      BlaMka(ref v2, ref v6, ref v10, ref v14);
      BlaMka(ref v3, ref v7, ref v11, ref v15);
      BlaMka(ref v0, ref v5, ref v10, ref v15);
      BlaMka(ref v1, ref v6, ref v11, ref v12);
      BlaMka(ref v2, ref v7, ref v8,  ref v13);
      BlaMka(ref v3, ref v4, ref v9,  ref v14);
   }

   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   private static void BlaMka(ref ulong a, ref ulong b, ref ulong c, ref ulong d)
   {
      a = a + b + (2UL * (uint)a * (uint)b);
      d = BitOperations.RotateRight(d ^ a, 32);
      c = c + d + (2UL * (uint)c * (uint)d);
      b = BitOperations.RotateRight(b ^ c, 24);
      a = a + b + (2UL * (uint)a * (uint)b);
      d = BitOperations.RotateRight(d ^ a, 16);
      c = c + d + (2UL * (uint)c * (uint)d);
      b = BitOperations.RotateRight(b ^ c, 63);
   }

   private static void XorInPlace(Span<ulong> destination, ReadOnlySpan<ulong> source)
   {
      if (Vector.IsHardwareAccelerated && Vector<ulong>.Count <= BlockUlongs)
      {
         var vecWidth = Vector<ulong>.Count;

         for (var i = 0; i < BlockUlongs; i += vecWidth)
         {
            var dVec = new Vector<ulong>(destination.Slice(i, vecWidth));
            var sVec = new Vector<ulong>(source.Slice(i, vecWidth));
            (dVec ^ sVec).CopyTo(destination.Slice(i, vecWidth));
         }
      }
      else
      {
         for (var i = 0; i < BlockUlongs; i++)
         {
            destination[i] ^= source[i];
         }
      }
   }

   private static void LoadBlockLittleEndian(ReadOnlySpan<byte> bytes, Span<ulong> destination)
   {
      if (BitConverter.IsLittleEndian)
      {
         MemoryMarshal.Cast<byte, ulong>(bytes).CopyTo(destination);
         return;
      }

      for (var i = 0; i < BlockUlongs; i++)
      {
         destination[i] = BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(i * 8, 8));
      }
   }

   private static void StoreBlockLittleEndian(ReadOnlySpan<ulong> source, Span<byte> bytes)
   {
      if (BitConverter.IsLittleEndian)
      {
         MemoryMarshal.AsBytes(source).CopyTo(bytes);
         return;
      }

      for (var i = 0; i < BlockUlongs; i++)
      {
         BinaryPrimitives.WriteUInt64LittleEndian(bytes.Slice(i * 8, 8), source[i]);
      }
   }
}
