using System.Globalization;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Secrets;

/// <summary>
/// <see cref="ISymmetricTokenKeyProvider"/> backed by <see cref="IKeyRing"/> from <c>Beskar.Secrets</c>,
/// enabling zero-downtime key rotation, versioned <c>kid</c> resolution (<c>&lt;keyName&gt;:v&lt;version&gt;</c>),
/// purpose isolation, and immediate revocation without caching long-lived plaintext keys in token services.
/// </summary>
public sealed class SecretsSymmetricTokenKeyProvider : ISymmetricTokenKeyProvider
{
   private const int KeyRingExportLength = 32;

   private readonly IKeyRing _keyRing;
   private readonly string _keyName;
   private readonly KeyPurpose _purpose;

   /// <summary>Initializes a new <see cref="SecretsSymmetricTokenKeyProvider"/>.</summary>
   public SecretsSymmetricTokenKeyProvider(
      IKeyRing keyRing,
      string keyName,
      KeyPurpose purpose = KeyPurpose.SymmetricSigning)
   {
      ArgumentNullException.ThrowIfNull(keyRing);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

      if (keyName.Length > 128 || keyName.IndexOf(':') >= 0 || keyName.IndexOf('.') >= 0 || ContainsWhitespaceOrControlChars(keyName.AsSpan()))
      {
         throw new ArgumentException("KeyName must be at most 128 characters and cannot contain ':', '.', whitespace, or control characters.", nameof(keyName));
      }

      _keyRing = keyRing;
      _keyName = keyName;
      _purpose = purpose;
   }

   /// <summary>Gets the logical key family name inside <see cref="IKeyRing"/>.</summary>
   public string KeyName => _keyName;

   /// <summary>Gets the cryptographic <see cref="KeyPurpose"/> enforced on every export.</summary>
   public KeyPurpose Purpose => _purpose;

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportActiveKey(Span<byte> destination, out string keyId, out int bytesWritten)
   {
      keyId = string.Empty;
      bytesWritten = 0;

      if (destination.Length < KeyRingExportLength)
      {
         return new(TokenError.InvalidArgument("Destination buffer must be at least 32 bytes."));
      }

      var result = _keyRing.ExportPrimaryKey(_keyName, _purpose, destination[..KeyRingExportLength]);

      if (result.Failed)
      {
         return new(MapSecretError(result.Error));
      }

      keyId = FormatKeyId(_keyName, result.Success.Version);
      bytesWritten = KeyRingExportLength;
      return new();
   }

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportKey(ReadOnlySpan<char> keyId, Span<byte> destination, out int bytesWritten)
   {
      bytesWritten = 0;

      if (destination.Length < KeyRingExportLength)
      {
         return new(TokenError.InvalidArgument("Destination buffer must be at least 32 bytes."));
      }

      if (!TryParseKeyId(keyId, out var parsedName, out var version))
      {
         return new(TokenError.KeyNotFound(new string(keyId)));
      }

      if (!parsedName.Equals(_keyName.AsSpan(), StringComparison.Ordinal))
      {
         return new(TokenError.KeyNotFound(new string(keyId)));
      }

      var result = _keyRing.ExportKeyVersion(parsedName, version, _purpose, destination[..KeyRingExportLength]);

      if (result.Failed)
      {
         return new(MapSecretError(result.Error));
      }

      bytesWritten = KeyRingExportLength;
      return new();
   }

   /// <summary>Formats a canonical versioned key identifier (<c>&lt;keyName&gt;:v&lt;version&gt;</c>).</summary>
   public static string FormatKeyId(string keyName, uint version)
      => string.Create(CultureInfo.InvariantCulture, $"{keyName}:v{version}");

   /// <summary>Parses a versioned key identifier into its key family name and 1-based version number.</summary>
   public static bool TryParseKeyId(ReadOnlySpan<char> keyId, out ReadOnlySpan<char> keyName, out uint version)
   {
      keyName = default;
      version = 0;

      var sep = keyId.LastIndexOf(":v", StringComparison.Ordinal);

      if (sep <= 0 || sep + 2 >= keyId.Length)
      {
         return false;
      }

      var verSpan = keyId[(sep + 2)..];

      if (!uint.TryParse(verSpan, NumberStyles.None, CultureInfo.InvariantCulture, out version) || version == 0)
      {
         return false;
      }

      keyName = keyId[..sep];
      return true;
   }

   internal static TokenError MapSecretError(SecretError error)
   {
      var code = error.Code switch
      {
         SecretErrorCode.KeyNotFound => TokenErrorCode.KeyNotFound,
         SecretErrorCode.KeyRevoked => TokenErrorCode.KeyRevoked,
         SecretErrorCode.KeyExpired => TokenErrorCode.KeyExpired,
         SecretErrorCode.InvalidPurpose => TokenErrorCode.KeyPurposeMismatch,
         SecretErrorCode.UnsupportedAlgorithm => TokenErrorCode.UnsupportedAlgorithm,
         SecretErrorCode.InvalidArgument => TokenErrorCode.InvalidArgument,
         _ => TokenErrorCode.InvalidSignature
      };

      return TokenError.Create(code, error.Message);
   }

   internal static bool ContainsWhitespaceOrControlChars(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsWhiteSpace(value[i]) || char.IsControl(value[i]))
         {
            return true;
         }
      }

      return false;
   }
}
