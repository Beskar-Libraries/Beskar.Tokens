namespace Beskar.Tokens.AspNetCore;

/// <summary>
/// Zero-allocation Span-based HTTP credential header extractor rejecting CR/LF and control-character injection.
/// </summary>
public static class TokenHeaderExtractor
{
   /// <summary>Extracts a Bearer credential token from an <c>Authorization</c> header value.</summary>
   public static bool TryExtractBearer(ReadOnlySpan<char> authorizationHeader, out ReadOnlySpan<char> token)
   {
      if (TryExtractBearer(authorizationHeader, out var start, out var length))
      {
         token = authorizationHeader.Slice(start, length);
         return true;
      }

      token = default;
      return false;
   }

   /// <summary>Extracts the start index and length of a Bearer credential token from an <c>Authorization</c> header value.</summary>
   public static bool TryExtractBearer(ReadOnlySpan<char> authorizationHeader, out int start, out int length)
   {
      start = 0;
      length = 0;

      if (authorizationHeader.IsEmpty || ContainsControlChars(authorizationHeader))
      {
         return false;
      }

      var left = 0;
      var right = authorizationHeader.Length;

      while (left < right && authorizationHeader[left] == ' ')
      {
         left++;
      }

      while (right > left && authorizationHeader[right - 1] == ' ')
      {
         right--;
      }

      var trimmedLen = right - left;

      if (trimmedLen <= 7 || !authorizationHeader.Slice(left, 7).Equals("Bearer ".AsSpan(), StringComparison.OrdinalIgnoreCase))
      {
         return false;
      }

      left += 7;

      while (left < right && authorizationHeader[left] == ' ')
      {
         left++;
      }

      if (left >= right)
      {
         return false;
      }

      var candidate = authorizationHeader[left..right];

      if (!IsVisibleAsciiToken(candidate))
      {
         return false;
      }

      start = left;
      length = right - left;
      return true;
   }

   /// <summary>Extracts an API key from an <c>X-Api-Key</c> header value with control-character validation.</summary>
   public static bool TryExtractApiKey(ReadOnlySpan<char> headerValue, out ReadOnlySpan<char> apiKey)
   {
      if (TryExtractApiKey(headerValue, out var start, out var length))
      {
         apiKey = headerValue.Slice(start, length);
         return true;
      }

      apiKey = default;
      return false;
   }

   /// <summary>Extracts the start index and length of an API key from an <c>X-Api-Key</c> header value.</summary>
   public static bool TryExtractApiKey(ReadOnlySpan<char> headerValue, out int start, out int length)
   {
      start = 0;
      length = 0;

      if (headerValue.IsEmpty || ContainsControlChars(headerValue))
      {
         return false;
      }

      var left = 0;
      var right = headerValue.Length;

      while (left < right && headerValue[left] == ' ')
      {
         left++;
      }

      while (right > left && headerValue[right - 1] == ' ')
      {
         right--;
      }

      if (left >= right)
      {
         return false;
      }

      var trimmed = headerValue[left..right];

      if (!IsVisibleAsciiToken(trimmed))
      {
         return false;
      }

      start = left;
      length = right - left;
      return true;
   }

   private static bool IsVisibleAsciiToken(ReadOnlySpan<char> span)
   {
      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (ch < 0x21 || ch > 0x7E)
         {
            return false;
         }
      }

      return true;
   }

   private static bool ContainsControlChars(ReadOnlySpan<char> span)
   {
      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (ch < 0x20 || ch >= 0x7F)
         {
            return true;
         }
      }

      return false;
   }
}
