namespace Beskar.Tokens.Crypto;

/// <summary>
/// Allocation-free IEEE 802.3 CRC-32 checksum used for fast local API key integrity verification and secret-scanner validation.
/// </summary>
internal static class Crc32Checksum
{
   private static readonly uint[] Table = BuildTable();

   public static uint Compute(ReadOnlySpan<byte> data)
   {
      var crc = 0xFFFF_FFFFu;

      for (var i = 0; i < data.Length; i++)
      {
         crc = Table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
      }

      return crc ^ 0xFFFF_FFFFu;
   }

   public static uint ComputeAscii(ReadOnlySpan<char> ascii)
   {
      var crc = 0xFFFF_FFFFu;

      for (var i = 0; i < ascii.Length; i++)
      {
         crc = Table[(crc ^ (byte)ascii[i]) & 0xFFu] ^ (crc >> 8);
      }

      return crc ^ 0xFFFF_FFFFu;
   }

   private static uint[] BuildTable()
   {
      var table = new uint[256];

      for (uint i = 0; i < 256; i++)
      {
         var entry = i;

         for (var bit = 0; bit < 8; bit++)
         {
            entry = (entry & 1u) != 0
               ? (entry >> 1) ^ 0xEDB8_8320u
               : entry >> 1;
         }

         table[i] = entry;
      }

      return table;
   }
}
