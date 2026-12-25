using System.Buffers.Binary;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Implements PASETO Pre-Authentication Encoding (PAE) over contiguous byte spans with zero intermediate allocations.
/// </summary>
internal static class PasetoPae
{
   public static int ComputeLength(
      ReadOnlySpan<byte> p0,
      ReadOnlySpan<byte> p1,
      ReadOnlySpan<byte> p2,
      ReadOnlySpan<byte> p3)
      => checked(8 + (8 + p0.Length) + (8 + p1.Length) + (8 + p2.Length) + (8 + p3.Length));

   public static int ComputeLength(
      ReadOnlySpan<byte> p0,
      ReadOnlySpan<byte> p1,
      ReadOnlySpan<byte> p2,
      ReadOnlySpan<byte> p3,
      ReadOnlySpan<byte> p4)
      => checked(8 + (8 + p0.Length) + (8 + p1.Length) + (8 + p2.Length) + (8 + p3.Length) + (8 + p4.Length));

   public static int Encode(
      Span<byte> destination,
      ReadOnlySpan<byte> p0,
      ReadOnlySpan<byte> p1,
      ReadOnlySpan<byte> p2,
      ReadOnlySpan<byte> p3)
   {
      var offset = 0;
      WriteLe64(destination, ref offset, 4UL);
      WritePiece(destination, ref offset, p0);
      WritePiece(destination, ref offset, p1);
      WritePiece(destination, ref offset, p2);
      WritePiece(destination, ref offset, p3);
      return offset;
   }

   public static int Encode(
      Span<byte> destination,
      ReadOnlySpan<byte> p0,
      ReadOnlySpan<byte> p1,
      ReadOnlySpan<byte> p2,
      ReadOnlySpan<byte> p3,
      ReadOnlySpan<byte> p4)
   {
      var offset = 0;
      WriteLe64(destination, ref offset, 5UL);
      WritePiece(destination, ref offset, p0);
      WritePiece(destination, ref offset, p1);
      WritePiece(destination, ref offset, p2);
      WritePiece(destination, ref offset, p3);
      WritePiece(destination, ref offset, p4);
      return offset;
   }

   private static void WritePiece(Span<byte> destination, ref int offset, ReadOnlySpan<byte> piece)
   {
      WriteLe64(destination, ref offset, (ulong)piece.Length);
      piece.CopyTo(destination[offset..]);
      offset += piece.Length;
   }

   private static void WriteLe64(Span<byte> destination, ref int offset, ulong value)
   {
      BinaryPrimitives.WriteUInt64LittleEndian(destination[offset..(offset + 8)], value & 0x7FFF_FFFF_FFFF_FFFFUL);
      offset += 8;
   }
}
