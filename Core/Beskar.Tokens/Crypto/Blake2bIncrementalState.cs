using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Allocation-free stack-backed streaming RFC 7693 BLAKE2b state used by RFC 9106 Argon2 initial and variable-length hashing.
/// </summary>
internal ref struct Blake2bIncrementalState
{
   private readonly Span<ulong> _h;
   private readonly Span<byte> _block;
   private readonly Span<ulong> _m;
   private readonly Span<ulong> _v;
   private readonly int _digestLength;
   private ulong _t0;
   private ulong _t1;
   private int _blockPos;

   public Blake2bIncrementalState(
      int digestLength,
      Span<ulong> h,
      Span<byte> block,
      Span<ulong> m,
      Span<ulong> v)
   {
      if (digestLength is < 1 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(digestLength), "BLAKE2b output length must be between 1 and 64 bytes.");
      }

      _h = h;
      _block = block;
      _m = m;
      _v = v;
      _digestLength = digestLength;
      _t0 = 0;
      _t1 = 0;
      _blockPos = 0;

      Blake2b.InitialVector.CopyTo(_h);
      _h[0] ^= 0x0101_0000UL ^ (ulong)digestLength;
   }

   public void UpdateUInt32LittleEndian(uint value)
   {
      Span<byte> buf = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32LittleEndian(buf, value);
      Update(buf);
   }

   public void Update(scoped ReadOnlySpan<byte> data)
   {
      var offset = 0;

      while (offset < data.Length)
      {
         if (_blockPos == 128)
         {
            Blake2b.AddCounter(ref _t0, ref _t1, 128UL);
            Blake2b.Compress(_h, _block, _m, _v, _t0, _t1, isLast: false);
            _blockPos = 0;
         }

         var toCopy = Math.Min(128 - _blockPos, data.Length - offset);
         data.Slice(offset, toCopy).CopyTo(_block.Slice(_blockPos, toCopy));
         _blockPos += toCopy;
         offset += toCopy;
      }
   }

   public void FinalizeTo(Span<byte> destination)
   {
      if (destination.Length < _digestLength)
      {
         throw new ArgumentException("Destination buffer is too small for BLAKE2b digest.", nameof(destination));
      }

      Span<byte> outBlock = stackalloc byte[64];

      try
      {
         Blake2b.AddCounter(ref _t0, ref _t1, (ulong)_blockPos);

         if (_blockPos < 128)
         {
            _block[_blockPos..].Clear();
         }

         Blake2b.Compress(_h, _block, _m, _v, _t0, _t1, isLast: true);

         for (var i = 0; i < 8; i++)
         {
            BinaryPrimitives.WriteUInt64LittleEndian(outBlock.Slice(i * 8, 8), _h[i]);
         }

         outBlock[.._digestLength].CopyTo(destination);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(outBlock);
         ClearSensitiveState();
      }
   }

   public void ClearSensitiveState()
   {
      CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_h));
      CryptographicOperations.ZeroMemory(_block);
      CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_m));
      CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_v));
   }
}
