using System.Globalization;
using System.Text;
using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Passwords;

/// <summary>
/// Strict PHC String Format encoder and span-first parser for RFC 9106 Argon2 (<c>argon2id</c>, <c>argon2i</c>, <c>argon2d</c>)
/// and legacy PBKDF2 (<c>pbkdf2-sha512</c>, <c>pbkdf2-sha256</c>) hashes using unpadded canonical Base64.
/// </summary>
internal static class PhcHashCodec
{
   public const int MaxEncodedHashLength = 512;

   public static string FormatArgon2id(
      int memorySizeKiB,
      int iterations,
      int parallelism,
      ReadOnlySpan<char> pepperKeyId,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> hash)
   {
      var sb = new StringBuilder(140);
      sb.Append("$argon2id$v=19$m=");
      sb.Append(memorySizeKiB.ToString(CultureInfo.InvariantCulture));
      sb.Append(",t=");
      sb.Append(iterations.ToString(CultureInfo.InvariantCulture));
      sb.Append(",p=");
      sb.Append(parallelism.ToString(CultureInfo.InvariantCulture));

      if (!pepperKeyId.IsEmpty)
      {
         if (!InMemoryPasswordPepperProvider.IsValidPhcKeyId(pepperKeyId))
         {
            throw new ArgumentException("Pepper key identifier contains characters invalid for PHC format.", nameof(pepperKeyId));
         }

         sb.Append(",kid=");
         sb.Append(pepperKeyId);
      }

      sb.Append('$');
      AppendUnpaddedBase64(sb, salt);
      sb.Append('$');
      AppendUnpaddedBase64(sb, hash);
      return sb.ToString();
   }

   public static string FormatPbkdf2(
      PasswordHashAlgorithm algorithm,
      int iterations,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> hash)
   {
      var id = algorithm switch
      {
         PasswordHashAlgorithm.Pbkdf2Sha512 => "pbkdf2-sha512",
         PasswordHashAlgorithm.Pbkdf2Sha256 => "pbkdf2-sha256",
         _ => throw new ArgumentOutOfRangeException(nameof(algorithm), "Expected PBKDF2 algorithm.")
      };

      var sb = new StringBuilder(128);
      sb.Append('$');
      sb.Append(id);
      sb.Append("$i=");
      sb.Append(iterations.ToString(CultureInfo.InvariantCulture));
      sb.Append('$');
      AppendUnpaddedBase64(sb, salt);
      sb.Append('$');
      AppendUnpaddedBase64(sb, hash);
      return sb.ToString();
   }

   public static bool TryParse(
      ReadOnlySpan<char> encoded,
      Span<byte> saltDestination,
      out int saltLength,
      Span<byte> hashDestination,
      out int hashLength,
      out ParsedPhcHeader header)
   {
      saltLength = 0;
      hashLength = 0;
      header = default;

      if (encoded.IsEmpty || encoded.Length > MaxEncodedHashLength || encoded[0] != '$')
      {
         return false;
      }

      var rest = encoded[1..];

      if (!TryReadSegment(ref rest, out var algSeg))
      {
         return false;
      }

      if (algSeg.SequenceEqual("argon2id".AsSpan()))
      {
         return TryParseArgon2(PasswordHashAlgorithm.Argon2id, rest, saltDestination, out saltLength, hashDestination, out hashLength, out header);
      }

      if (algSeg.SequenceEqual("argon2i".AsSpan()))
      {
         return TryParseArgon2(PasswordHashAlgorithm.Argon2i, rest, saltDestination, out saltLength, hashDestination, out hashLength, out header);
      }

      if (algSeg.SequenceEqual("argon2d".AsSpan()))
      {
         return TryParseArgon2(PasswordHashAlgorithm.Argon2d, rest, saltDestination, out saltLength, hashDestination, out hashLength, out header);
      }

      if (algSeg.SequenceEqual("pbkdf2-sha512".AsSpan()))
      {
         return TryParsePbkdf2(PasswordHashAlgorithm.Pbkdf2Sha512, rest, saltDestination, out saltLength, hashDestination, out hashLength, out header);
      }

      if (algSeg.SequenceEqual("pbkdf2-sha256".AsSpan()))
      {
         return TryParsePbkdf2(PasswordHashAlgorithm.Pbkdf2Sha256, rest, saltDestination, out saltLength, hashDestination, out hashLength, out header);
      }

      return false;
   }

   private static bool TryParseArgon2(
      PasswordHashAlgorithm algorithm,
      ReadOnlySpan<char> rest,
      Span<byte> saltDestination,
      out int saltLength,
      Span<byte> hashDestination,
      out int hashLength,
      out ParsedPhcHeader header)
   {
      saltLength = 0;
      hashLength = 0;
      header = default;

      if (!TryReadSegment(ref rest, out var versionSeg)
         || !versionSeg.StartsWith("v=".AsSpan(), StringComparison.Ordinal)
         || !TryParseCanonicalInt(versionSeg[2..], out var version)
         || version != 19)
      {
         return false;
      }

      if (!TryReadSegment(ref rest, out var paramSeg)
         || !TryReadSegment(ref rest, out var saltSeg)
         || rest.IsEmpty
         || rest.IndexOf('$') >= 0)
      {
         return false;
      }

      var hashSeg = rest;
      var hasM = false;
      var hasT = false;
      var hasP = false;
      var hasKid = false;
      var memoryKiB = 0;
      var iterations = 0;
      var parallelism = 0;
      string? pepperKeyId = null;

      var paramRest = paramSeg;

      while (!paramRest.IsEmpty)
      {
         var comma = paramRest.IndexOf(',');
         scoped ReadOnlySpan<char> item;

         if (comma < 0)
         {
            item = paramRest;
            paramRest = ReadOnlySpan<char>.Empty;
         }
         else
         {
            item = paramRest[..comma];
            paramRest = paramRest[(comma + 1)..];

            if (paramRest.IsEmpty)
            {
               return false;
            }
         }

         var eq = item.IndexOf('=');

         if (eq <= 0 || eq == item.Length - 1)
         {
            return false;
         }

         var name = item[..eq];
         var val = item[(eq + 1)..];

         if (name.SequenceEqual("m".AsSpan()))
         {
            if (hasM || !TryParseCanonicalInt(val, out memoryKiB))
            {
               return false;
            }

            hasM = true;
         }
         else if (name.SequenceEqual("t".AsSpan()))
         {
            if (hasT || !TryParseCanonicalInt(val, out iterations))
            {
               return false;
            }

            hasT = true;
         }
         else if (name.SequenceEqual("p".AsSpan()))
         {
            if (hasP || !TryParseCanonicalInt(val, out parallelism))
            {
               return false;
            }

            hasP = true;
         }
         else if (name.SequenceEqual("kid".AsSpan()))
         {
            if (hasKid || !InMemoryPasswordPepperProvider.IsValidPhcKeyId(val))
            {
               return false;
            }

            pepperKeyId = val.ToString();
            hasKid = true;
         }
         else
         {
            return false;
         }
      }

      if (!hasM || !hasT || !hasP
         || memoryKiB < 8
         || iterations < 1
         || parallelism < 1
         || memoryKiB < 8L * parallelism)
      {
         return false;
      }

      if (!TryDecodeStrictUnpaddedBase64(saltSeg, saltDestination, out saltLength)
         || saltLength < 8
         || !TryDecodeStrictUnpaddedBase64(hashSeg, hashDestination, out hashLength)
         || hashLength < 16)
      {
         return false;
      }

      header = new ParsedPhcHeader(algorithm, version, memoryKiB, iterations, parallelism, pepperKeyId);
      return true;
   }

   private static bool TryParsePbkdf2(
      PasswordHashAlgorithm algorithm,
      ReadOnlySpan<char> rest,
      Span<byte> saltDestination,
      out int saltLength,
      Span<byte> hashDestination,
      out int hashLength,
      out ParsedPhcHeader header)
   {
      saltLength = 0;
      hashLength = 0;
      header = default;

      if (!TryReadSegment(ref rest, out var paramSeg)
         || !TryReadSegment(ref rest, out var saltSeg)
         || rest.IsEmpty
         || rest.IndexOf('$') >= 0)
      {
         return false;
      }

      var hashSeg = rest;

      if (!paramSeg.StartsWith("i=".AsSpan(), StringComparison.Ordinal)
         || !TryParseCanonicalInt(paramSeg[2..], out var iterations)
         || iterations < 1)
      {
         return false;
      }

      if (!TryDecodeStrictUnpaddedBase64(saltSeg, saltDestination, out saltLength)
         || saltLength < 8
         || !TryDecodeStrictUnpaddedBase64(hashSeg, hashDestination, out hashLength)
         || hashLength < 16)
      {
         return false;
      }

      header = new ParsedPhcHeader(algorithm, Version: 0, MemorySizeKiB: 0, Iterations: iterations, Parallelism: 1, PepperKeyId: null);
      return true;
   }

   private static bool TryParseCanonicalInt(ReadOnlySpan<char> value, out int result)
   {
      result = 0;

      if (value.IsEmpty || (value.Length > 1 && value[0] == '0'))
      {
         return false;
      }

      return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out result);
   }

   private static bool TryReadSegment(ref ReadOnlySpan<char> remaining, out ReadOnlySpan<char> segment)
   {
      var sep = remaining.IndexOf('$');

      if (sep <= 0)
      {
         segment = [];
         return false;
      }

      segment = remaining[..sep];
      remaining = remaining[(sep + 1)..];
      return true;
   }

   private static void AppendUnpaddedBase64(StringBuilder sb, ReadOnlySpan<byte> bytes)
   {
      var maxChars = ((bytes.Length + 2) / 3) * 4;
      Span<char> chars = maxChars <= 128 ? stackalloc char[maxChars] : new char[maxChars];

      if (!Convert.TryToBase64Chars(bytes, chars, out var written))
      {
         throw new InvalidOperationException("Failed to Base64-encode PHC field.");
      }

      while (written > 0 && chars[written - 1] == '=')
      {
         written--;
      }

      sb.Append(chars[..written]);
   }

   private static bool TryDecodeStrictUnpaddedBase64(ReadOnlySpan<char> encoded, Span<byte> destination, out int bytesWritten)
   {
      bytesWritten = 0;

      if (encoded.IsEmpty || encoded.Length > 128)
      {
         return false;
      }

      var mod = encoded.Length % 4;

      if (mod == 1)
      {
         return false;
      }

      for (var i = 0; i < encoded.Length; i++)
      {
         var ch = encoded[i];
         var ok = ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/';

         if (!ok)
         {
            return false;
         }
      }

      var pad = mod == 0 ? 0 : 4 - mod;
      var paddedLen = encoded.Length + pad;
      Span<char> padded = stackalloc char[132];
      encoded.CopyTo(padded);

      for (var i = 0; i < pad; i++)
      {
         padded[encoded.Length + i] = '=';
      }

      if (!Convert.TryFromBase64Chars(padded[..paddedLen], destination, out var decodedLen))
      {
         return false;
      }

      Span<char> reencoded = stackalloc char[132];

      if (!Convert.TryToBase64Chars(destination[..decodedLen], reencoded, out var reLen))
      {
         return false;
      }

      while (reLen > 0 && reencoded[reLen - 1] == '=')
      {
         reLen--;
      }

      if (reLen != encoded.Length || !reencoded[..reLen].SequenceEqual(encoded))
      {
         destination[..decodedLen].Clear();
         return false;
      }

      bytesWritten = decodedLen;
      return true;
   }
}
