using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;

namespace Beskar.Tokens.ApiKeys;

/// <summary>
/// Zero-allocation Span-based parser and local CRC-32 integrity verifier for prefixed API keys
/// formatted as <c>&lt;prefix&gt;_&lt;env&gt;_&lt;publicId&gt;_&lt;secret&gt;&lt;crc32(6 base62)&gt;</c>.
/// </summary>
public static class ApiKeyParser
{
   /// <summary>Length of the trailing fixed-width Base62 CRC-32 checksum.</summary>
   public const int ChecksumLength = 6;

   /// <summary>Minimum secret entropy characters required (excluding the 6-character checksum).</summary>
   public const int MinSecretLength = 16;

   /// <summary>Parses and verifies the local CRC-32 checksum of a prefixed API key without allocating.</summary>
   public static bool TryParse(
      ReadOnlySpan<char> rawKey,
      out ParsedApiKey parsed,
      out TokenErrorCode errorCode,
      int maxKeyLength = 256)
   {
      parsed = default;
      errorCode = TokenErrorCode.MalformedToken;

      if (rawKey.IsEmpty)
      {
         return false;
      }

      if (rawKey.Length > maxKeyLength)
      {
         errorCode = TokenErrorCode.PayloadTooLarge;
         return false;
      }

      for (var i = 0; i < rawKey.Length; i++)
      {
         var ch = rawKey[i];

         if (ch <= 0x20 || ch > 0x7E)
         {
            return false;
         }
      }

      var firstUnderscore = rawKey.IndexOf('_');

      if (firstUnderscore is <= 0 or > 24)
      {
         return false;
      }

      var prefix = rawKey[..firstUnderscore];

      if (!IsValidLabel(prefix))
      {
         return false;
      }

      var afterPrefix = rawKey[(firstUnderscore + 1)..];
      var secondUnderscore = afterPrefix.IndexOf('_');

      if (secondUnderscore is <= 0 or > 24)
      {
         return false;
      }

      var envSegment = afterPrefix[..secondUnderscore];

      if (!IsValidLabel(envSegment))
      {
         return false;
      }

      var afterEnv = afterPrefix[(secondUnderscore + 1)..];
      var thirdUnderscore = afterEnv.IndexOf('_');

      if (thirdUnderscore is < 6 or > 48)
      {
         return false;
      }

      var publicId = afterEnv[..thirdUnderscore];

      if (!Base62Codec.IsValidBase62(publicId))
      {
         return false;
      }

      var bodyAndChecksum = afterEnv[(thirdUnderscore + 1)..];

      if (bodyAndChecksum.Length < MinSecretLength + ChecksumLength || bodyAndChecksum.IndexOf('_') >= 0)
      {
         return false;
      }

      var secret = bodyAndChecksum[..^ChecksumLength];
      var checksum = bodyAndChecksum[^ChecksumLength..];

      if (!Base62Codec.IsValidBase62(secret))
      {
         return false;
      }

      if (!Base62Codec.TryDecodeUInt32Fixed6(checksum, out var embeddedCrc))
      {
         errorCode = TokenErrorCode.ChecksumMismatch;
         return false;
      }

      var bodyWithoutChecksum = rawKey[..^ChecksumLength];
      var expectedCrc = Crc32Checksum.ComputeAscii(bodyWithoutChecksum);

      if (embeddedCrc != expectedCrc)
      {
         errorCode = TokenErrorCode.ChecksumMismatch;
         return false;
      }

      var environment = ClassifyEnvironment(envSegment);
      parsed = new ParsedApiKey(prefix, envSegment, environment, publicId, secret, checksum);
      errorCode = TokenErrorCode.None;
      return true;
   }

   /// <summary>Formats a canonical environment segment string for <see cref="ApiKeyEnvironment"/>.</summary>
   public static string ResolveEnvironmentSegment(ApiKeyEnvironment environment, string? customLabel)
      => environment switch
      {
         ApiKeyEnvironment.Live => "live",
         ApiKeyEnvironment.Test => "test",
         ApiKeyEnvironment.Sandbox => "sandbox",
         ApiKeyEnvironment.Dev => "dev",
         ApiKeyEnvironment.Staging => "staging",
         ApiKeyEnvironment.Custom => ValidateCustomLabel(customLabel),
         _ => throw new ArgumentOutOfRangeException(nameof(environment))
      };

   /// <summary>Validates that a prefix or environment label contains only lowercase ASCII letters, digits, or hyphens.</summary>
   public static bool IsValidLabel(ReadOnlySpan<char> label)
   {
      if (label.IsEmpty || label.Length > 24)
      {
         return false;
      }

      for (var i = 0; i < label.Length; i++)
      {
         var ch = label[i];
         var ok = (uint)(ch - 'a') <= 25u || (uint)(ch - '0') <= 9u || ch == '-';

         if (!ok)
         {
            return false;
         }
      }

      return true;
   }

   private static string ValidateCustomLabel(string? customLabel)
   {
      if (string.IsNullOrWhiteSpace(customLabel))
      {
         throw new ArgumentException("CustomEnvironmentLabel must be provided when Environment is Custom.", nameof(customLabel));
      }

      var trimmed = customLabel.Trim().ToLowerInvariant();

      if (!IsValidLabel(trimmed.AsSpan()))
      {
         throw new ArgumentException("Custom environment label must contain only lowercase ASCII letters, digits, or hyphens.", nameof(customLabel));
      }

      if (trimmed is "live" or "test" or "sandbox" or "dev" or "staging")
      {
         throw new ArgumentException($"Custom environment label '{trimmed}' is reserved for a built-in ApiKeyEnvironment.", nameof(customLabel));
      }

      return trimmed;
   }

   private static ApiKeyEnvironment ClassifyEnvironment(ReadOnlySpan<char> segment)
   {
      if (segment is "live")
      {
         return ApiKeyEnvironment.Live;
      }

      if (segment is "test")
      {
         return ApiKeyEnvironment.Test;
      }

      if (segment is "sandbox")
      {
         return ApiKeyEnvironment.Sandbox;
      }

      if (segment is "dev")
      {
         return ApiKeyEnvironment.Dev;
      }

      if (segment is "staging")
      {
         return ApiKeyEnvironment.Staging;
      }

      return ApiKeyEnvironment.Custom;
   }
}
