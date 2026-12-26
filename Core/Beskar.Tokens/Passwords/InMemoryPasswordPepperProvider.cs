using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Passwords;

/// <summary>
/// Thread-safe, disposable in-memory <see cref="IPasswordPepperProvider"/> supporting versioned pepper rotation,
/// key revocation, provider cloning for multi-container DI builds, and deterministic memory zeroization.
/// </summary>
public sealed class InMemoryPasswordPepperProvider : IPasswordPepperProvider, IDisposable
{
   private readonly Lock _gate = new();
   private readonly Dictionary<string, PepperEntry> _entries = new(StringComparer.Ordinal);
   private string? _activeKeyId;
   private bool _disposed;

   /// <summary>Creates a new provider seeded with a cryptographically random pepper key.</summary>
   public static InMemoryPasswordPepperProvider CreateRandom(int keySizeBytes = 32, string keyId = "pep_v1")
   {
      if (keySizeBytes is < 16 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(keySizeBytes), "Pepper key length must be between 16 and 64 bytes.");
      }

      var provider = new InMemoryPasswordPepperProvider();
      Span<byte> key = stackalloc byte[keySizeBytes];

      try
      {
         RandomNumberGenerator.Fill(key);
         provider.AddKey(keyId, key, makeActive: true);
         return provider;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(key);
      }
   }

   /// <summary>Registers a versioned pepper key copy and optionally promotes it as the active hashing pepper.</summary>
   public void AddKey(string keyId, ReadOnlySpan<byte> keyMaterial, bool makeActive = true)
      => AddKeyCore(keyId, keyMaterial, makeActive, allowOverwrite: true);

   /// <summary>Generates and activates a new random pepper key while retaining older keys for verification and automatic rehash.</summary>
   public string Rotate(string newKeyId, int keySizeBytes = 32)
   {
      if (keySizeBytes is < 16 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(keySizeBytes), "Pepper key length must be between 16 and 64 bytes.");
      }

      Span<byte> key = stackalloc byte[keySizeBytes];

      try
      {
         RandomNumberGenerator.Fill(key);
         AddKeyCore(newKeyId, key, makeActive: true, allowOverwrite: false);
         return newKeyId;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(key);
      }
   }

   private void AddKeyCore(string keyId, ReadOnlySpan<byte> keyMaterial, bool makeActive, bool allowOverwrite)
   {
      ValidateKeyId(keyId);

      if (keyMaterial.Length is < 16 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(keyMaterial), "Pepper key length must be between 16 and 64 bytes.");
      }

      var copy = keyMaterial.ToArray();
      var stored = false;

      try
      {
         lock (_gate)
         {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_entries.TryGetValue(keyId, out var existing))
            {
               if (existing.IsRevoked)
               {
                  throw new InvalidOperationException($"Revoked pepper key identifier '{keyId}' cannot be reused.");
               }

               if (!allowOverwrite)
               {
                  throw new InvalidOperationException($"Pepper key identifier '{keyId}' already exists and cannot be overwritten by rotation.");
               }

               CryptographicOperations.ZeroMemory(existing.KeyBytes);
            }

            _entries[keyId] = new PepperEntry(copy, IsRevoked: false);
            stored = true;

            if (makeActive)
            {
               _activeKeyId = keyId;
            }
         }
      }
      finally
      {
         if (!stored)
         {
            CryptographicOperations.ZeroMemory(copy);
         }
      }
   }

   /// <summary>Revokes a pepper key and zeroes its bytes so hashes bound to it can no longer verify.</summary>
   public bool RevokeKey(string keyId)
   {
      if (string.IsNullOrEmpty(keyId))
      {
         return false;
      }

      lock (_gate)
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (!_entries.TryGetValue(keyId, out var entry))
         {
            return false;
         }

         CryptographicOperations.ZeroMemory(entry.KeyBytes);
         _entries[keyId] = new PepperEntry([], IsRevoked: true);

         if (string.Equals(_activeKeyId, keyId, StringComparison.Ordinal))
         {
            _activeKeyId = null;
         }

         return true;
      }
   }

   /// <summary>Creates an independent clone with copied key material so disposing one provider never zeroes another.</summary>
   public InMemoryPasswordPepperProvider Clone()
   {
      var clone = new InMemoryPasswordPepperProvider();

      lock (_gate)
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         foreach (var (id, entry) in _entries)
         {
            clone._entries[id] = new PepperEntry(entry.KeyBytes.Length > 0 ? [.. entry.KeyBytes] : [], entry.IsRevoked);
         }

         clone._activeKeyId = _activeKeyId;
      }

      return clone;
   }

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportActivePepper(Span<byte> destination, out string keyId, out int bytesWritten)
   {
      lock (_gate)
      {
         if (_disposed)
         {
            keyId = string.Empty;
            bytesWritten = 0;
            return new(new TokenError(TokenErrorCode.Disposed, "Password pepper provider has been disposed."));
         }

         if (_activeKeyId is null || !_entries.TryGetValue(_activeKeyId, out var entry))
         {
            keyId = string.Empty;
            bytesWritten = 0;
            return new(new TokenError(TokenErrorCode.KeyNotFound, "No active password pepper key is configured."));
         }

         if (entry.IsRevoked)
         {
            keyId = string.Empty;
            bytesWritten = 0;
            return new(TokenError.KeyRevoked(_activeKeyId));
         }

         if (destination.Length < entry.KeyBytes.Length)
         {
            keyId = string.Empty;
            bytesWritten = 0;
            return new(TokenError.InvalidArgument("Destination buffer is too small for pepper key."));
         }

         entry.KeyBytes.CopyTo(destination);
         keyId = _activeKeyId;
         bytesWritten = entry.KeyBytes.Length;
         return new();
      }
   }

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportPepper(ReadOnlySpan<char> keyId, Span<byte> destination, out int bytesWritten)
   {
      if (keyId.IsEmpty)
      {
         bytesWritten = 0;
         return new(new TokenError(TokenErrorCode.KeyNotFound, "Pepper key identifier is empty."));
      }

      var lookup = keyId.ToString();

      lock (_gate)
      {
         if (_disposed)
         {
            bytesWritten = 0;
            return new(new TokenError(TokenErrorCode.Disposed, "Password pepper provider has been disposed."));
         }

         if (!_entries.TryGetValue(lookup, out var entry))
         {
            bytesWritten = 0;
            return new(TokenError.KeyNotFound(lookup));
         }

         if (entry.IsRevoked)
         {
            bytesWritten = 0;
            return new(TokenError.KeyRevoked(lookup));
         }

         if (destination.Length < entry.KeyBytes.Length)
         {
            bytesWritten = 0;
            return new(TokenError.InvalidArgument("Destination buffer is too small for pepper key."));
         }

         entry.KeyBytes.CopyTo(destination);
         bytesWritten = entry.KeyBytes.Length;
         return new();
      }
   }

   /// <summary>Deterministically zeroes all held pepper key material.</summary>
   public void Dispose()
   {
      lock (_gate)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;
         _activeKeyId = null;

         foreach (var entry in _entries.Values)
         {
            if (entry.KeyBytes.Length > 0)
            {
               CryptographicOperations.ZeroMemory(entry.KeyBytes);
            }
         }

         _entries.Clear();
      }
   }

   internal static void ValidateKeyId(string keyId)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      if (keyId.Length > 64)
      {
         throw new ArgumentException("Pepper key identifier cannot exceed 64 characters.", nameof(keyId));
      }

      if (!IsValidPhcKeyId(keyId.AsSpan()))
      {
         throw new ArgumentException("Pepper key identifier may only contain ASCII letters, digits, '.', '_', ':', or '-'.", nameof(keyId));
      }
   }

   internal static bool IsValidPhcKeyId(ReadOnlySpan<char> keyId)
   {
      if (keyId.IsEmpty || keyId.Length > 64)
      {
         return false;
      }

      for (var i = 0; i < keyId.Length; i++)
      {
         var ch = keyId[i];
         var ok = ch is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '_' or ':' or '-';

         if (!ok)
         {
            return false;
         }
      }

      return true;
   }

   private readonly record struct PepperEntry(byte[] KeyBytes, bool IsRevoked);
}
