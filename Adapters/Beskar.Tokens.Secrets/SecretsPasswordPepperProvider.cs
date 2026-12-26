using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Secrets;

/// <summary>
/// <see cref="IPasswordPepperProvider"/> backed by <see cref="IKeyRing"/> from <c>Beskar.Secrets</c>,
/// isolating password pepper material from token signing keys and supporting zero-downtime key rotation
/// with automatic <c>NeedsRehash</c> upgrades.
/// </summary>
public sealed class SecretsPasswordPepperProvider : IPasswordPepperProvider
{
   private const int KeyRingExportLength = 32;

   private readonly IKeyRing _keyRing;
   private readonly string _keyName;
   private readonly KeyPurpose _purpose;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="SecretsPasswordPepperProvider"/>.</summary>
   public SecretsPasswordPepperProvider(
      IKeyRing keyRing,
      string keyName,
      KeyPurpose purpose = KeyPurpose.SymmetricSigning,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(keyRing);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

      if (keyName.Length > 48 || !IsValidPhcKeyName(keyName.AsSpan()))
      {
         throw new ArgumentException("KeyName must be at most 48 characters and contain only ASCII letters, digits, '.', '_', or '-'.", nameof(keyName));
      }

      _keyRing = keyRing;
      _keyName = keyName;
      _purpose = purpose;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <summary>Gets the logical key family name inside <see cref="IKeyRing"/>.</summary>
   public string KeyName => _keyName;

   /// <summary>Gets the cryptographic <see cref="KeyPurpose"/> enforced on every export.</summary>
   public KeyPurpose Purpose => _purpose;

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportActivePepper(Span<byte> destination, out string keyId, out int bytesWritten)
   {
      keyId = string.Empty;
      bytesWritten = 0;

      if (destination.Length < KeyRingExportLength)
      {
         return new(TokenError.InvalidArgument("Destination buffer must be at least 32 bytes."));
      }

      var slice = destination[..KeyRingExportLength];
      var exported = false;

      try
      {
         var result = _keyRing.ExportPrimaryKey(_keyName, _purpose, slice);

         if (result.Failed)
         {
            return new(SecretsSymmetricTokenKeyProvider.MapSecretError(result.Error));
         }

         var formattedKeyId = SecretsSymmetricTokenKeyProvider.FormatKeyId(_keyName, result.Success.Version);

         if (result.Success.ExpiresAt.HasValue && _timeProvider.GetUtcNow() >= result.Success.ExpiresAt.Value)
         {
            return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Active pepper key '{formattedKeyId}' has expired."));
         }

         keyId = formattedKeyId;
         bytesWritten = KeyRingExportLength;
         exported = true;
         return new();
      }
      catch (ObjectDisposedException)
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Underlying secret key ring has been disposed."));
      }
      finally
      {
         if (!exported)
         {
            CryptographicOperations.ZeroMemory(slice);
         }
      }
   }

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportPepper(ReadOnlySpan<char> keyId, Span<byte> destination, out int bytesWritten)
   {
      bytesWritten = 0;

      if (destination.Length < KeyRingExportLength)
      {
         return new(TokenError.InvalidArgument("Destination buffer must be at least 32 bytes."));
      }

      if (!SecretsSymmetricTokenKeyProvider.TryParseKeyId(keyId, out var parsedName, out var version)
         || !parsedName.Equals(_keyName.AsSpan(), StringComparison.Ordinal))
      {
         return new(TokenError.KeyNotFound(new string(keyId)));
      }

      var slice = destination[..KeyRingExportLength];
      var exported = false;

      try
      {
         var result = _keyRing.ExportKeyVersion(parsedName, version, _purpose, slice);

         if (result.Failed)
         {
            return new(SecretsSymmetricTokenKeyProvider.MapSecretError(result.Error));
         }

         bytesWritten = KeyRingExportLength;
         exported = true;
         return new();
      }
      catch (ObjectDisposedException)
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Underlying secret key ring has been disposed."));
      }
      finally
      {
         if (!exported)
         {
            CryptographicOperations.ZeroMemory(slice);
         }
      }
   }

   private static bool IsValidPhcKeyName(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];
         var ok = ch is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '_' or '-';

         if (!ok)
         {
            return false;
         }
      }

      return true;
   }
}
