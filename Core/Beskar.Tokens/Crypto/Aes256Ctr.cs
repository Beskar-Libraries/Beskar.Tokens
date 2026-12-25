using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Hardware-accelerated AES-256-CTR stream cipher used by PASETO <c>v3.local</c> with 128-bit big-endian counter increment.
/// </summary>
internal static class Aes256Ctr
{
   public static void Transform(
      ReadOnlySpan<byte> key32,
      ReadOnlySpan<byte> counterNonce16,
      ReadOnlySpan<byte> input,
      Span<byte> output)
   {
      if (key32.Length != 32)
      {
         throw new ArgumentException("AES-256-CTR requires a 32-byte key.", nameof(key32));
      }

      if (counterNonce16.Length != 16)
      {
         throw new ArgumentException("AES-256-CTR requires a 16-byte initial counter block.", nameof(counterNonce16));
      }

      if (output.Length < input.Length)
      {
         throw new ArgumentException("Destination buffer is smaller than input.", nameof(output));
      }

      if (input.IsEmpty)
      {
         return;
      }

      Span<byte> counter = stackalloc byte[16];
      Span<byte> keystream = stackalloc byte[16];
      counterNonce16.CopyTo(counter);

      var keyCopy = key32.ToArray();

      try
      {
         using var aes = Aes.Create();
         aes.Key = keyCopy;

         var offset = 0;

         while (offset < input.Length)
         {
            aes.EncryptEcb(counter, keystream, PaddingMode.None);

            var blockLen = Math.Min(16, input.Length - offset);

            for (var i = 0; i < blockLen; i++)
            {
               output[offset + i] = (byte)(input[offset + i] ^ keystream[i]);
            }

            offset += blockLen;
            IncrementBigEndian128(counter);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keyCopy);
         CryptographicOperations.ZeroMemory(counter);
         CryptographicOperations.ZeroMemory(keystream);
      }
   }

   private static void IncrementBigEndian128(Span<byte> counter)
   {
      for (var i = 15; i >= 0; i--)
      {
         if (++counter[i] != 0)
         {
            break;
         }
      }
   }
}
