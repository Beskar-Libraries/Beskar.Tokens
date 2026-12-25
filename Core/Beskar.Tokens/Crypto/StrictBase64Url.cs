using System.Buffers;
using System.Buffers.Text;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Strict RFC 7515 / PASETO Base64Url codec rejecting padding, whitespace, invalid characters, and non-canonical trailing bits.
/// </summary>
internal static class StrictBase64Url
{
   public static int GetEncodedLength(int byteCount)
      => Base64Url.GetEncodedLength(byteCount);

   public static int EncodeToChars(ReadOnlySpan<byte> bytes, Span<char> destination)
      => Base64Url.EncodeToChars(bytes, destination);

   public static int EncodeToUtf8(ReadOnlySpan<byte> bytes, Span<byte> destination)
      => Base64Url.EncodeToUtf8(bytes, destination);

   public static bool TryGetExactDecodedLength(int base64UrlLength, out int decodedLength)
   {
      if (base64UrlLength < 0)
      {
         decodedLength = 0;
         return false;
      }

      var rem = base64UrlLength & 3;

      if (rem == 1)
      {
         decodedLength = 0;
         return false;
      }

      var fullBlocks = base64UrlLength >> 2;
      var extraBytes = rem == 0 ? 0 : rem - 1;
      decodedLength = (fullBlocks * 3) + extraBytes;
      return true;
   }

   public static bool TryDecodeFromChars(ReadOnlySpan<char> input, Span<byte> destination, out int bytesWritten)
   {
      bytesWritten = 0;

      if (input.IsEmpty)
      {
         return true;
      }

      if (!TryGetExactDecodedLength(input.Length, out var expectedBytes) || destination.Length < expectedBytes)
      {
         return false;
      }

      for (var i = 0; i < input.Length; i++)
      {
         if (!IsBase64UrlChar(input[i]))
         {
            return false;
         }
      }

      if (!HasZeroTrailingBits(input))
      {
         return false;
      }

      var status = Base64Url.DecodeFromChars(input, destination, out var consumed, out bytesWritten);
      return status == OperationStatus.Done && consumed == input.Length && bytesWritten == expectedBytes;
   }

   public static bool IsCanonicalBase64Url(ReadOnlySpan<char> input)
   {
      if (input.IsEmpty)
      {
         return true;
      }

      if ((input.Length & 3) == 1)
      {
         return false;
      }

      for (var i = 0; i < input.Length; i++)
      {
         if (!IsBase64UrlChar(input[i]))
         {
            return false;
         }
      }

      return HasZeroTrailingBits(input);
   }

   private static bool IsBase64UrlChar(char ch)
      => (uint)(ch - 'A') <= 25u
         || (uint)(ch - 'a') <= 25u
         || (uint)(ch - '0') <= 9u
         || ch == '-'
         || ch == '_';

   private static bool HasZeroTrailingBits(ReadOnlySpan<char> input)
   {
      var rem = input.Length & 3;

      if (rem == 0)
      {
         return true;
      }

      var lastVal = DecodeCharValue(input[^1]);

      if (rem == 2)
      {
         return (lastVal & 0x0F) == 0;
      }

      return (lastVal & 0x03) == 0;
   }

   private static int DecodeCharValue(char ch)
   {
      if ((uint)(ch - 'A') <= 25u)
      {
         return ch - 'A';
      }

      if ((uint)(ch - 'a') <= 25u)
      {
         return ch - 'a' + 26;
      }

      if ((uint)(ch - '0') <= 9u)
      {
         return ch - '0' + 52;
      }

      return ch == '-' ? 62 : 63;
   }
}
