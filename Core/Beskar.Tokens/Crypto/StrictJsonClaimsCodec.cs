using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Reflection-free, NativeAOT-safe UTF-8 JSON parser and serializer enforcing strict duplicate-key rejection
/// for JWT headers, JWT payloads, PASETO payloads, and PASETO footers.
/// </summary>
internal static class StrictJsonClaimsCodec
{
   public static bool TryValidateNoDuplicateKeysAndDepth(ReadOnlySpan<byte> utf8Json, int maxDepth = 4)
   {
      if (utf8Json.IsEmpty || !Utf8.IsValid(utf8Json))
      {
         return false;
      }

      var handled = false;

      if (utf8Json.IndexOf((byte)'\\') < 0 && TryValidateFlatObjectZeroAlloc(utf8Json, maxDepth, out handled))
      {
         return true;
      }

      if (handled)
      {
         return false;
      }

      try
      {
         var reader = new Utf8JsonReader(
            utf8Json,
            new JsonReaderOptions
            {
               AllowTrailingCommas = false,
               CommentHandling = JsonCommentHandling.Disallow,
               MaxDepth = maxDepth
            });

         if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
         {
            return false;
         }

         if (!ValidateObjectNoDuplicateKeys(ref reader))
         {
            return false;
         }

         return !reader.Read();
      }
      catch (Exception ex) when (ex is JsonException or InvalidOperationException)
      {
         return false;
      }
   }

   private static bool TryValidateFlatObjectZeroAlloc(ReadOnlySpan<byte> utf8Json, int maxDepth, out bool handled)
   {
      handled = false;
      Span<int> starts = stackalloc int[24];
      Span<int> lengths = stackalloc int[24];
      var count = 0;

      try
      {
         var reader = new Utf8JsonReader(
            utf8Json,
            new JsonReaderOptions
            {
               AllowTrailingCommas = false,
               CommentHandling = JsonCommentHandling.Disallow,
               MaxDepth = maxDepth
            });

         if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
         {
            handled = true;
            return false;
         }

         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
               handled = true;
               return !reader.Read();
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
               handled = true;
               return false;
            }

            if (count >= 24)
            {
               return false;
            }

            var keySpan = reader.ValueSpan;
            var keyStart = (int)reader.TokenStartIndex + 1;
            var keyLen = keySpan.Length;

            if (keyStart < 0 || keyStart + keyLen > utf8Json.Length)
            {
               return false;
            }

            for (var i = 0; i < count; i++)
            {
               if (lengths[i] == keyLen && utf8Json.Slice(starts[i], lengths[i]).SequenceEqual(keySpan))
               {
                  handled = true;
                  return false;
               }
            }

            starts[count] = keyStart;
            lengths[count] = keyLen;
            count++;

            if (!reader.Read())
            {
               handled = true;
               return false;
            }

            if (reader.TokenType == JsonTokenType.StartObject)
            {
               return false;
            }

            if (reader.TokenType == JsonTokenType.StartArray)
            {
               while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
               {
                  if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                  {
                     return false;
                  }
               }

               if (reader.TokenType != JsonTokenType.EndArray)
               {
                  handled = true;
                  return false;
               }
            }
         }

         handled = true;
         return false;
      }
      catch (JsonException)
      {
         handled = true;
         return false;
      }
   }

   private static bool ValidateObjectNoDuplicateKeys(ref Utf8JsonReader reader)
   {
      var seenKeys = new HashSet<string>(StringComparer.Ordinal);

      while (reader.Read())
      {
         if (reader.TokenType == JsonTokenType.EndObject)
         {
            return true;
         }

         if (reader.TokenType != JsonTokenType.PropertyName)
         {
            return false;
         }

         var propName = reader.GetString();

         if (propName is null || !seenKeys.Add(propName))
         {
            return false;
         }

         if (!reader.Read())
         {
            return false;
         }

         if (!ValidateValue(ref reader))
         {
            return false;
         }
      }

      return false;
   }

   private static bool ValidateValue(ref Utf8JsonReader reader)
   {
      if (reader.TokenType == JsonTokenType.StartObject)
      {
         return ValidateObjectNoDuplicateKeys(ref reader);
      }

      if (reader.TokenType == JsonTokenType.StartArray)
      {
         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndArray)
            {
               return true;
            }

            if (!ValidateValue(ref reader))
            {
               return false;
            }
         }

         return false;
      }

      if (reader.TokenType == JsonTokenType.String)
      {
         _ = reader.GetString();
         return true;
      }

      return true;
   }

   public static bool HasUnpairedSurrogates(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (char.IsHighSurrogate(ch))
         {
            if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
            {
               return true;
            }

            i++;
         }
         else if (char.IsLowSurrogate(ch))
         {
            return true;
         }
      }

      return false;
   }

   public static bool TryParseJwtNumericDate(ref Utf8JsonReader reader, out DateTimeOffset timestampUtc)
   {
      timestampUtc = default;

      if (reader.TokenType != JsonTokenType.Number)
      {
         return false;
      }

      if (!reader.TryGetInt64(out var unixSeconds))
      {
         if (!reader.TryGetDouble(out var dbl)
            || !double.IsFinite(dbl)
            || dbl < -62135596800.0
            || dbl > 253402300799.0)
         {
            return false;
         }

         unixSeconds = (long)Math.Floor(dbl);
      }

      if (unixSeconds < -62135596800L || unixSeconds > 253402300799L)
      {
         return false;
      }

      timestampUtc = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
      return true;
   }

   public static bool TryParsePasetoRfc3339(ref Utf8JsonReader reader, out DateTimeOffset timestampUtc)
   {
      timestampUtc = default;

      if (reader.TokenType != JsonTokenType.String)
      {
         return false;
      }

      var str = reader.GetString();

      if (string.IsNullOrEmpty(str))
      {
         return false;
      }

      return TryParseRfc3339ExactUtc(str.AsSpan(), out timestampUtc);
   }

   private static bool TryParseRfc3339ExactUtc(ReadOnlySpan<char> value, out DateTimeOffset timestampUtc)
   {
      timestampUtc = default;

      if (value.Length < 20 || value.Length > 64)
      {
         return false;
      }

      if (!IsAsciiDigit(value[0]) || !IsAsciiDigit(value[1]) || !IsAsciiDigit(value[2]) || !IsAsciiDigit(value[3])
         || value[4] != '-'
         || !IsAsciiDigit(value[5]) || !IsAsciiDigit(value[6])
         || value[7] != '-'
         || !IsAsciiDigit(value[8]) || !IsAsciiDigit(value[9])
         || (value[10] != 'T' && value[10] != 't')
         || !IsAsciiDigit(value[11]) || !IsAsciiDigit(value[12])
         || value[13] != ':'
         || !IsAsciiDigit(value[14]) || !IsAsciiDigit(value[15])
         || value[16] != ':'
         || !IsAsciiDigit(value[17]) || !IsAsciiDigit(value[18]))
      {
         return false;
      }

      var year = ((value[0] - '0') * 1000) + ((value[1] - '0') * 100) + ((value[2] - '0') * 10) + (value[3] - '0');
      var month = ((value[5] - '0') * 10) + (value[6] - '0');
      var day = ((value[8] - '0') * 10) + (value[9] - '0');
      var hour = ((value[11] - '0') * 10) + (value[12] - '0');
      var minute = ((value[14] - '0') * 10) + (value[15] - '0');
      var second = ((value[17] - '0') * 10) + (value[18] - '0');

      if (year < 1
         || month is < 1 or > 12
         || day < 1
         || day > DateTime.DaysInMonth(year, month)
         || hour > 23
         || minute > 59
         || second > 59)
      {
         return false;
      }

      var pos = 19;
      var fracTicks = 0L;

      if (pos < value.Length && value[pos] == '.')
      {
         pos++;
         var fracDigits = 0;
         var scale = 1_000_000L;

         while (pos < value.Length && IsAsciiDigit(value[pos]))
         {
            var digit = value[pos] - '0';

            if (scale > 0)
            {
               fracTicks += digit * scale;
               scale /= 10;
            }

            pos++;
            fracDigits++;
         }

         if (fracDigits is 0 or > 9)
         {
            return false;
         }
      }

      if (pos >= value.Length)
      {
         return false;
      }

      long offsetTicks;

      if ((value[pos] == 'Z' || value[pos] == 'z') && pos == value.Length - 1)
      {
         offsetTicks = 0L;
      }
      else if ((value[pos] == '+' || value[pos] == '-')
         && pos + 6 == value.Length
         && IsAsciiDigit(value[pos + 1]) && IsAsciiDigit(value[pos + 2])
         && value[pos + 3] == ':'
         && IsAsciiDigit(value[pos + 4]) && IsAsciiDigit(value[pos + 5]))
      {
         var offsetHour = ((value[pos + 1] - '0') * 10) + (value[pos + 2] - '0');
         var offsetMinute = ((value[pos + 4] - '0') * 10) + (value[pos + 5] - '0');

         if (offsetHour > 23 || offsetMinute > 59)
         {
            return false;
         }

         var absOffsetTicks = (offsetHour * TimeSpan.TicksPerHour) + (offsetMinute * TimeSpan.TicksPerMinute);
         offsetTicks = value[pos] == '+' ? absOffsetTicks : -absOffsetTicks;
      }
      else
      {
         return false;
      }

      var localTicks = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc).Ticks + fracTicks;
      var utcTicks = localTicks - offsetTicks;

      if (utcTicks < DateTimeOffset.MinValue.UtcTicks || utcTicks > DateTimeOffset.MaxValue.UtcTicks)
      {
         return false;
      }

      timestampUtc = new DateTimeOffset(utcTicks, TimeSpan.Zero);
      return true;
   }

   private static bool IsAsciiDigit(char ch)
      => (uint)(ch - '0') <= 9u;

   public static void WriteCustomClaims(Utf8JsonWriter writer, ReadOnlySpan<TokenClaim> claims)
   {
      for (var i = 0; i < claims.Length; i++)
      {
         var claim = claims[i];

         if (string.IsNullOrEmpty(claim.Name))
         {
            continue;
         }

         switch (claim.Kind)
         {
            case TokenClaimValueKind.Boolean:
               if (bool.TryParse(claim.Value, out var boolVal))
               {
                  writer.WriteBoolean(claim.Name, boolVal);
               }
               else
               {
                  writer.WriteString(claim.Name, claim.Value);
               }

               break;

            case TokenClaimValueKind.Number:
               if (long.TryParse(claim.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var longVal))
               {
                  writer.WriteNumber(claim.Name, longVal);
               }
               else if (ulong.TryParse(claim.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var ulongVal))
               {
                  writer.WriteNumber(claim.Name, ulongVal);
               }
               else if (decimal.TryParse(claim.Value, NumberStyles.Number, CultureInfo.InvariantCulture, out var decVal))
               {
                  writer.WriteNumber(claim.Name, decVal);
               }
               else if (double.TryParse(claim.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var dblVal)
                  && double.IsFinite(dblVal))
               {
                  writer.WriteNumber(claim.Name, dblVal);
               }
               else
               {
                  writer.WriteString(claim.Name, claim.Value);
               }

               break;

            default:
               writer.WriteString(claim.Name, claim.Value);
               break;
         }
      }
   }

   public static bool TryReadScalarClaim(ref Utf8JsonReader reader, string name, out TokenClaim claim)
   {
      claim = default;

      switch (reader.TokenType)
      {
         case JsonTokenType.String:
            claim = new(name, reader.GetString() ?? string.Empty, TokenClaimValueKind.String);
            return true;

         case JsonTokenType.Number:
            var raw = Encoding.UTF8.GetString(reader.ValueSpan);
            claim = new(name, raw, TokenClaimValueKind.Number);
            return true;

         case JsonTokenType.True:
            claim = new(name, "true", TokenClaimValueKind.Boolean);
            return true;

         case JsonTokenType.False:
            claim = new(name, "false", TokenClaimValueKind.Boolean);
            return true;

         default:
            reader.Skip();
            return false;
      }
   }

   public static bool TryReadStringArrayOrSingle(ref Utf8JsonReader reader, List<string> target)
   {
      if (reader.TokenType == JsonTokenType.String)
      {
         var s = reader.GetString();

         if (!string.IsNullOrEmpty(s))
         {
            target.Add(s);
         }

         return true;
      }

      if (reader.TokenType == JsonTokenType.StartArray)
      {
         while (reader.Read())
         {
            if (reader.TokenType == JsonTokenType.EndArray)
            {
               return true;
            }

            if (reader.TokenType != JsonTokenType.String)
            {
               return false;
            }

            var item = reader.GetString();

            if (!string.IsNullOrEmpty(item))
            {
               target.Add(item);
            }
         }

         return false;
      }

      return false;
   }

   public static bool TryReadScopeList(ref Utf8JsonReader reader, List<string> target)
   {
      if (reader.TokenType == JsonTokenType.String)
      {
         var raw = reader.GetString();

         if (string.IsNullOrWhiteSpace(raw))
         {
            return true;
         }

         var span = raw.AsSpan();

         while (!span.IsEmpty)
         {
            var space = span.IndexOf(' ');
            ReadOnlySpan<char> part;

            if (space >= 0)
            {
               part = span[..space].Trim();
               span = span[(space + 1)..];
            }
            else
            {
               part = span.Trim();
               span = default;
            }

            if (!part.IsEmpty)
            {
               target.Add(new string(part));
            }
         }

         return true;
      }

      if (reader.TokenType == JsonTokenType.StartArray)
      {
         return TryReadStringArrayOrSingle(ref reader, target);
      }

      return false;
   }

   public static bool HasAllRequiredScopes(ReadOnlySpan<string> held, ReadOnlySpan<string> required)
   {
      if (required.IsEmpty)
      {
         return true;
      }

      for (var i = 0; i < required.Length; i++)
      {
         var req = required[i];
         var found = false;

         for (var j = 0; j < held.Length; j++)
         {
            if (string.Equals(held[j], req, StringComparison.Ordinal))
            {
               found = true;
               break;
            }
         }

         if (!found)
         {
            return false;
         }
      }

      return true;
   }
}
