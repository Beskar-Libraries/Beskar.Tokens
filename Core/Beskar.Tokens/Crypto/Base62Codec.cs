using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Unbiased Base62 (<c>0-9A-Za-z</c>) generator and fixed-width 32-bit encoder used for prefixed API keys and CRC-32 checksums.
/// </summary>
internal static class Base62Codec
{
   private const string Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
   private const int RejectionThreshold = 248;

   public static void FillRandomBase62(Span<char> destination)
   {
      Span<byte> randomBuf = stackalloc byte[64];
      var written = 0;

      try
      {
         while (written < destination.Length)
         {
            RandomNumberGenerator.Fill(randomBuf);

            for (var i = 0; i < randomBuf.Length && written < destination.Length; i++)
            {
               var b = randomBuf[i];

               if (b < RejectionThreshold)
               {
                  destination[written++] = Alphabet[b % 62];
               }
            }
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(randomBuf);
      }
   }

   public static void EncodeUInt32Fixed6(uint value, Span<char> destination)
   {
      var remaining = value;

      for (var i = 5; i >= 0; i--)
      {
         destination[i] = Alphabet[(int)(remaining % 62u)];
         remaining /= 62u;
      }
   }

   public static bool TryDecodeUInt32Fixed6(ReadOnlySpan<char> input, out uint value)
   {
      value = 0;

      if (input.Length != 6)
      {
         return false;
      }

      ulong acc = 0;

      for (var i = 0; i < 6; i++)
      {
         var digit = DecodeDigit(input[i]);

         if (digit < 0)
         {
            return false;
         }

         acc = (acc * 62UL) + (ulong)digit;
      }

      if (acc > uint.MaxValue)
      {
         return false;
      }

      value = (uint)acc;
      return true;
   }

   public static bool IsValidBase62(ReadOnlySpan<char> input)
   {
      for (var i = 0; i < input.Length; i++)
      {
         if (DecodeDigit(input[i]) < 0)
         {
            return false;
         }
      }

      return true;
   }

   private static int DecodeDigit(char ch)
   {
      if ((uint)(ch - '0') <= 9u)
      {
         return ch - '0';
      }

      if ((uint)(ch - 'A') <= 25u)
      {
         return (ch - 'A') + 10;
      }

      if ((uint)(ch - 'a') <= 25u)
      {
         return (ch - 'a') + 36;
      }

      return -1;
   }
}
