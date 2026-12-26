using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Span-based IPv4 and IPv6 exact IP and CIDR range matcher with IPv4-mapped IPv6 normalization.
/// </summary>
internal static class CidrMatcher
{
   public static bool IsValidRule(ReadOnlySpan<char> rule)
      => TryParseRule(rule, out _, out _);

   public static bool MatchesAny(ReadOnlySpan<char> remoteIp, ReadOnlySpan<string> allowedCidrs)
   {
      if (allowedCidrs.IsEmpty)
      {
         return true;
      }

      if (remoteIp.IsEmpty || !TryParseStrictIpAddress(remoteIp, out var clientIp))
      {
         return false;
      }

      if (clientIp.IsIPv4MappedToIPv6)
      {
         clientIp = clientIp.MapToIPv4();
      }

      Span<byte> clientBytes = stackalloc byte[16];

      if (!clientIp.TryWriteBytes(clientBytes, out var clientLen))
      {
         return false;
      }

      var clientSlice = clientBytes[..clientLen];

      for (var i = 0; i < allowedCidrs.Length; i++)
      {
         var rule = allowedCidrs[i];

         if (!string.IsNullOrWhiteSpace(rule) && MatchesSingle(clientIp.AddressFamily, clientSlice, rule.AsSpan().Trim()))
         {
            return true;
         }
      }

      return false;
   }

   private static bool MatchesSingle(AddressFamily clientFamily, ReadOnlySpan<byte> clientBytes, ReadOnlySpan<char> rule)
   {
      if (!TryParseRule(rule, out var networkIp, out var prefixLength))
      {
         return false;
      }

      if (networkIp.AddressFamily != clientFamily)
      {
         return false;
      }

      Span<byte> netBytes = stackalloc byte[16];

      if (!networkIp.TryWriteBytes(netBytes, out var netLen) || netLen != clientBytes.Length)
      {
         return false;
      }

      var fullBytes = prefixLength / 8;
      var remainingBits = prefixLength % 8;

      for (var i = 0; i < fullBytes; i++)
      {
         if (clientBytes[i] != netBytes[i])
         {
            return false;
         }
      }

      if (remainingBits > 0)
      {
         var mask = (byte)(0xFF << (8 - remainingBits));

         if ((clientBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask))
         {
            return false;
         }
      }

      return true;
   }

   private static bool TryParseRule(ReadOnlySpan<char> rule, out IPAddress address, out int prefixLength)
   {
      address = IPAddress.None;
      prefixLength = 0;

      if (rule.IsEmpty)
      {
         return false;
      }

      var slash = rule.IndexOf('/');
      ReadOnlySpan<char> ipPart;

      if (slash >= 0)
      {
         ipPart = rule[..slash];
         var maskPart = rule[(slash + 1)..];

         if (maskPart.IsEmpty
            || (maskPart.Length > 1 && maskPart[0] == '0')
            || !int.TryParse(maskPart, NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength))
         {
            return false;
         }
      }
      else
      {
         ipPart = rule;
      }

      if (!TryParseStrictIpAddress(ipPart, out var parsed))
      {
         return false;
      }

      if (parsed.IsIPv4MappedToIPv6)
      {
         if (slash >= 0)
         {
            if (prefixLength is < 96 or > 128)
            {
               return false;
            }

            prefixLength -= 96;
         }

         parsed = parsed.MapToIPv4();
      }

      var maxBits = parsed.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;

      if (slash < 0)
      {
         prefixLength = maxBits;
      }
      else if ((uint)prefixLength > (uint)maxBits)
      {
         return false;
      }

      address = parsed;
      return true;
   }

   private static bool TryParseStrictIpAddress(ReadOnlySpan<char> input, out IPAddress address)
   {
      address = IPAddress.None;

      if (input.IsEmpty)
      {
         return false;
      }

      if (input.IndexOf(':') < 0)
      {
         if (!IsCanonicalIpv4DottedQuad(input))
         {
            return false;
         }

         return IPAddress.TryParse(input, out address!) && address.AddressFamily == AddressFamily.InterNetwork;
      }

      if (!IsCanonicalIpv6LiteralChars(input))
      {
         return false;
      }

      var dotIdx = input.IndexOf('.');

      if (dotIdx >= 0)
      {
         var lastColon = input.LastIndexOf(':');

         if (lastColon < 0 || !IsCanonicalIpv4DottedQuad(input[(lastColon + 1)..]))
         {
            return false;
         }
      }

      return IPAddress.TryParse(input, out address!)
         && address.AddressFamily == AddressFamily.InterNetworkV6
         && address.ScopeId == 0;
   }

   private static bool IsCanonicalIpv6LiteralChars(ReadOnlySpan<char> input)
   {
      for (var i = 0; i < input.Length; i++)
      {
         var ch = input[i];
         var valid = (uint)(ch - '0') <= 9u
            || (uint)(ch - 'a') <= 5u
            || (uint)(ch - 'A') <= 5u
            || ch == ':'
            || ch == '.';

         if (!valid)
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsCanonicalIpv4DottedQuad(ReadOnlySpan<char> input)
   {
      var dotCount = 0;
      var octetStart = 0;

      for (var i = 0; i <= input.Length; i++)
      {
         if (i < input.Length && input[i] != '.')
         {
            if ((uint)(input[i] - '0') > 9u)
            {
               return false;
            }

            continue;
         }

         var octetLen = i - octetStart;

         if (octetLen is < 1 or > 3)
         {
            return false;
         }

         if (octetLen > 1 && input[octetStart] == '0')
         {
            return false;
         }

         var value = 0;

         for (var j = octetStart; j < i; j++)
         {
            value = (value * 10) + (input[j] - '0');
         }

         if (value > 255)
         {
            return false;
         }

         if (i < input.Length)
         {
            dotCount++;
            octetStart = i + 1;
         }
      }

      return dotCount == 3;
   }
}
