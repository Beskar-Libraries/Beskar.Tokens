using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Zero-allocation span view produced by parsing a prefixed API key (<c>&lt;prefix&gt;_&lt;env&gt;_&lt;publicId&gt;_&lt;secret&gt;&lt;crc32&gt;</c>).
/// </summary>
public readonly ref struct ParsedApiKey
{
   /// <summary>Initializes a new <see cref="ParsedApiKey"/>.</summary>
   public ParsedApiKey(
      ReadOnlySpan<char> prefix,
      ReadOnlySpan<char> environmentSegment,
      ApiKeyEnvironment environment,
      ReadOnlySpan<char> publicId,
      ReadOnlySpan<char> secret,
      ReadOnlySpan<char> checksum)
   {
      Prefix = prefix;
      EnvironmentSegment = environmentSegment;
      Environment = environment;
      PublicId = publicId;
      Secret = secret;
      Checksum = checksum;
   }

   /// <summary>Gets the key prefix (for example, <c>bsk</c>).</summary>
   public ReadOnlySpan<char> Prefix { get; }

   /// <summary>Gets the raw environment label segment (for example, <c>live</c> or <c>test</c>).</summary>
   public ReadOnlySpan<char> EnvironmentSegment { get; }

   /// <summary>Gets the classified <see cref="ApiKeyEnvironment"/>.</summary>
   public ApiKeyEnvironment Environment { get; }

   /// <summary>Gets the non-secret indexed public identifier used for constant-time record lookup.</summary>
   public ReadOnlySpan<char> PublicId { get; }

   /// <summary>Gets the high-entropy secret segment.</summary>
   public ReadOnlySpan<char> Secret { get; }

   /// <summary>Gets the trailing Base62 CRC-32 checksum segment.</summary>
   public ReadOnlySpan<char> Checksum { get; }
}
