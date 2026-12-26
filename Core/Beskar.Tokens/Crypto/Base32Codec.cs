using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Zero-allocation RFC 4648 Base32 encoder and decoder for TOTP secrets and human-enterable tokens.
/// </summary>
public static class Base32Codec
{
   private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

   /// <summary>Returns the exact unpadded Base32 character length for <paramref name="byteCount"/> bytes.</summary>
   public static int GetEncodedLength(int byteCount)
      => byteCount <= 0 ? 0 : checked((int)((((long)byteCount * 8L) + 4L) / 5L));

   /// <summary>Returns the maximum decoded byte length for a Base32 string of <paramref name="charCount"/> characters.</summary>
   public static int GetMaxDecodedLength(int charCount)
      => charCount <= 0 ? 0 : (int)(((long)charCount * 5L) / 8L);

   /// <summary>Encodes <paramref name="bytes"/> as unpadded uppercase RFC 4648 Base32 directly into <paramref name="destination"/>.</summary>
   public static bool TryEncode(ReadOnlySpan<byte> bytes, Span<char> destination, out int charsWritten)
   {
      var needed = GetEncodedLength(bytes.Length);

      if (destination.Length < needed)
      {
         charsWritten = 0;
         return false;
      }

      if (bytes.IsEmpty)
      {
         charsWritten = 0;
         return true;
      }

      var bitBuffer = 0;
      var bitsLeft = 0;
      var outIdx = 0;

      for (var i = 0; i < bytes.Length; i++)
      {
         bitBuffer = (bitBuffer << 8) | bytes[i];
         bitsLeft += 8;

         while (bitsLeft >= 5)
         {
            bitsLeft -= 5;
            destination[outIdx++] = Alphabet[(bitBuffer >> bitsLeft) & 31];
         }
      }

      if (bitsLeft > 0)
      {
         destination[outIdx++] = Alphabet[(bitBuffer << (5 - bitsLeft)) & 31];
      }

      charsWritten = outIdx;
      return true;
   }

   /// <summary>Encodes <paramref name="bytes"/> as an unpadded uppercase RFC 4648 Base32 string.</summary>
   public static string Encode(ReadOnlySpan<byte> bytes)
   {
      if (bytes.IsEmpty)
      {
         return string.Empty;
      }

      var len = GetEncodedLength(bytes.Length);
      Span<char> buf = len <= 256 ? stackalloc char[len] : new char[len];

      try
      {
         TryEncode(bytes, buf, out var written);
         return new string(buf[..written]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buf));
      }
   }

   /// <summary>
   /// Decodes RFC 4648 Base32 characters into <paramref name="destination"/>.
   /// Supports case-insensitive input, optional padding, and optional space/hyphen separators.
   /// </summary>
   public static bool TryDecode(
      ReadOnlySpan<char> input,
      Span<byte> destination,
      out int bytesWritten,
      bool allowSeparators = true)
   {
      bytesWritten = 0;

      if (input.IsEmpty)
      {
         return true;
      }

      var bitBuffer = 0;
      var bitsLeft = 0;
      var outIdx = 0;
      var paddingCount = 0;
      var dataChars = 0;
      var succeeded = false;

      try
      {
         for (var i = 0; i < input.Length; i++)
         {
            var ch = input[i];

            if (allowSeparators && (ch == ' ' || ch == '-'))
            {
               continue;
            }

            if (ch == '=')
            {
               paddingCount++;
               continue;
            }

            if (paddingCount > 0)
            {
               return false;
            }

            var val = DecodeChar(ch);

            if (val < 0)
            {
               return false;
            }

            dataChars++;
            bitBuffer = (bitBuffer << 5) | val;
            bitsLeft += 5;

            if (bitsLeft >= 8)
            {
               bitsLeft -= 8;

               if (outIdx >= destination.Length)
               {
                  return false;
               }

               destination[outIdx++] = (byte)((bitBuffer >> bitsLeft) & 0xFF);
            }
         }

         var rem = dataChars & 7;

         if (rem is 1 or 3 or 6)
         {
            return false;
         }

         if (paddingCount > 0)
         {
            var expectedPadding = rem == 0 ? 0 : 8 - rem;

            if (dataChars == 0 || paddingCount != expectedPadding)
            {
               return false;
            }
         }

         if (bitsLeft > 0)
         {
            var mask = (1 << bitsLeft) - 1;

            if ((bitBuffer & mask) != 0)
            {
               return false;
            }
         }

         bytesWritten = outIdx;
         succeeded = true;
         return true;
      }
      finally
      {
         if (!succeeded && outIdx > 0)
         {
            CryptographicOperations.ZeroMemory(destination[..outIdx]);
         }
      }
   }

   private static int DecodeChar(char ch)
   {
      if ((uint)(ch - 'A') <= 25u)
      {
         return ch - 'A';
      }

      if ((uint)(ch - 'a') <= 25u)
      {
         return ch - 'a';
      }

      if ((uint)(ch - '2') <= 5u)
      {
         return (ch - '2') + 26;
      }

      return -1;
   }
}
