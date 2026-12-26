using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Stores;

/// <summary>
/// Thread-safe, versioned in-memory symmetric key ring supporting zero-downtime key rotation, revocation,
/// expiry enforcement, cloning for multiple DI providers, and deterministic memory zeroization on disposal.
/// </summary>
public sealed class InMemorySymmetricTokenKeyProvider : ISymmetricTokenKeyProvider, IDisposable
{
   private const int MaxKeyIdLength = 128;
   private const int MaxKeyPrefixLength = 112;

   private readonly Lock _gate = new();
   private readonly Dictionary<string, SymmetricKeySlot> _keys = new(StringComparer.Ordinal);
   private readonly TimeProvider _timeProvider;
   private readonly int _maxKeys;
   private string? _activeKeyId;
   private int _nextVersion;
   private bool _disposed;

   /// <summary>Initializes an empty <see cref="InMemorySymmetricTokenKeyProvider"/>.</summary>
   public InMemorySymmetricTokenKeyProvider(TimeProvider? timeProvider = null, int maxKeys = 4096)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _maxKeys = Math.Max(16, maxKeys);
   }

   /// <summary>Initializes an <see cref="InMemorySymmetricTokenKeyProvider"/> with an initial active symmetric key.</summary>
   public InMemorySymmetricTokenKeyProvider(
      string initialKeyId,
      ReadOnlySpan<byte> initialKeyMaterial,
      TimeProvider? timeProvider = null,
      DateTimeOffset? expiresAtUtc = null,
      int maxKeys = 4096)
      : this(timeProvider, maxKeys)
   {
      AddOrRotateKey(initialKeyId, initialKeyMaterial, makeActive: true, expiresAtUtc);
   }

   /// <summary>Gets the current number of tracked key entries (including revoked tombstones).</summary>
   public int Count
   {
      get
      {
         lock (_gate)
         {
            return _keys.Count;
         }
      }
   }

   /// <summary>Creates a new provider seeded with a cryptographically random 32-byte or 64-byte active key.</summary>
   public static InMemorySymmetricTokenKeyProvider CreateRandom(
      int keyLengthBytes = 32,
      string keyPrefix = "sym",
      TimeProvider? timeProvider = null)
   {
      ValidateKeyIdOrPrefix(keyPrefix, nameof(keyPrefix), MaxKeyPrefixLength);

      if (keyLengthBytes is < 32 or > 128)
      {
         throw new ArgumentOutOfRangeException(nameof(keyLengthBytes), "Symmetric key length must be between 32 and 128 bytes.");
      }

      Span<byte> randomKey = stackalloc byte[keyLengthBytes];

      try
      {
         RandomNumberGenerator.Fill(randomKey);
         return new InMemorySymmetricTokenKeyProvider($"{keyPrefix}-v1", randomKey, timeProvider);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(randomKey);
      }
   }

   /// <summary>Adds a symmetric key (defensively cloned) and optionally promotes it as the active signing/encryption key.</summary>
   public void AddOrRotateKey(
      string keyId,
      ReadOnlySpan<byte> keyMaterial,
      bool makeActive = true,
      DateTimeOffset? expiresAtUtc = null)
   {
      ValidateKeyIdOrPrefix(keyId, nameof(keyId));

      if (keyMaterial.Length is < 32 or > 128)
      {
         throw new ArgumentException("Symmetric key material must be between 32 and 128 bytes.", nameof(keyMaterial));
      }

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Key expiry must be in the future.");
      }

      var cloned = keyMaterial.ToArray();
      var stored = false;

      try
      {
         lock (_gate)
         {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_keys.TryGetValue(keyId, out var previous))
            {
               if (previous.IsRevoked)
               {
                  throw new InvalidOperationException($"Revoked key identifier '{keyId}' cannot be reused.");
               }

               CryptographicOperations.ZeroMemory(previous.Bytes);
            }
            else if (_keys.Count >= _maxKeys)
            {
               PruneExpiredLocked(now);

               if (_keys.Count >= _maxKeys)
               {
                  throw new InvalidOperationException($"Symmetric key provider has reached its maximum capacity of {_maxKeys} keys.");
               }
            }

            _keys[keyId] = new SymmetricKeySlot(cloned, expiresAtUtc, isRevoked: false);
            stored = true;

            if (makeActive || _activeKeyId is null)
            {
               _activeKeyId = keyId;
            }
         }
      }
      finally
      {
         if (!stored)
         {
            CryptographicOperations.ZeroMemory(cloned);
         }
      }
   }

   /// <summary>Rotates to a newly generated random key while keeping older keys available for verification/decryption.</summary>
   public string RotateRandom(int keyLengthBytes = 32, string keyPrefix = "sym", TimeSpan? lifetime = null)
   {
      ValidateKeyIdOrPrefix(keyPrefix, nameof(keyPrefix), MaxKeyPrefixLength);

      if (keyLengthBytes is < 32 or > 128)
      {
         throw new ArgumentOutOfRangeException(nameof(keyLengthBytes), "Symmetric key length must be between 32 and 128 bytes.");
      }

      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(lifetime), "Key lifetime must be positive.");
      }

      var now = _timeProvider.GetUtcNow();
      var expiresAt = lifetime.HasValue
         ? (lifetime.Value > DateTimeOffset.MaxValue - now
            ? DateTimeOffset.MaxValue
            : now.Add(lifetime.Value))
         : (DateTimeOffset?)null;
      Span<byte> keyBuf = stackalloc byte[keyLengthBytes];

      try
      {
         RandomNumberGenerator.Fill(keyBuf);
         var cloned = keyBuf.ToArray();
         var stored = false;

         try
         {
            lock (_gate)
            {
               ObjectDisposedException.ThrowIf(_disposed, this);

               if (_keys.Count >= _maxKeys)
               {
                  PruneExpiredLocked(now);

                  if (_keys.Count >= _maxKeys)
                  {
                     throw new InvalidOperationException($"Symmetric key provider has reached its maximum capacity of {_maxKeys} keys.");
                  }
               }

               string newKeyId;

               do
               {
                  var version = ++_nextVersion + 1;
                  newKeyId = string.Create(CultureInfo.InvariantCulture, $"{keyPrefix}-v{version}");
               }
               while (_keys.ContainsKey(newKeyId));

               ValidateKeyIdOrPrefix(newKeyId, nameof(keyPrefix), MaxKeyIdLength);

               _keys[newKeyId] = new SymmetricKeySlot(cloned, expiresAt, isRevoked: false);
               stored = true;
               _activeKeyId = newKeyId;
               return newKeyId;
            }
         }
         finally
         {
            if (!stored)
            {
               CryptographicOperations.ZeroMemory(cloned);
            }
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keyBuf);
      }
   }

   /// <summary>Revokes a specific key and zeroes its bytes in memory immediately.</summary>
   public bool RevokeKey(string keyId)
   {
      if (string.IsNullOrWhiteSpace(keyId))
      {
         return false;
      }

      lock (_gate)
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (!_keys.TryGetValue(keyId, out var slot))
         {
            return false;
         }

         CryptographicOperations.ZeroMemory(slot.Bytes);
         _keys[keyId] = new SymmetricKeySlot([], slot.ExpiresAtUtc, isRevoked: true);

         if (string.Equals(_activeKeyId, keyId, StringComparison.Ordinal))
         {
            _activeKeyId = null;
         }

         return true;
      }
   }

   /// <summary>Zeroes and removes all expired non-revoked keys to reclaim memory deterministically.</summary>
   public int PruneExpiredKeys()
   {
      var now = _timeProvider.GetUtcNow();

      lock (_gate)
      {
         if (_disposed)
         {
            return 0;
         }

         return PruneExpiredLocked(now);
      }
   }

   /// <summary>Creates an independent clone with copied key material so disposing one DI provider cannot zero another's keys.</summary>
   public InMemorySymmetricTokenKeyProvider Clone()
      => Clone(timeProviderOverride: null);

   /// <summary>Creates an independent clone with copied key material and an optional replacement <see cref="TimeProvider"/>.</summary>
   public InMemorySymmetricTokenKeyProvider Clone(TimeProvider? timeProviderOverride)
   {
      lock (_gate)
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         var copy = new InMemorySymmetricTokenKeyProvider(timeProviderOverride ?? _timeProvider, _maxKeys);

         foreach (var pair in _keys)
         {
            if (pair.Value.IsRevoked)
            {
               copy._keys[pair.Key] = new SymmetricKeySlot([], pair.Value.ExpiresAtUtc, isRevoked: true);
            }
            else
            {
               copy._keys[pair.Key] = new SymmetricKeySlot(pair.Value.Bytes.ToArray(), pair.Value.ExpiresAtUtc, isRevoked: false);
            }
         }

         copy._activeKeyId = _activeKeyId;
         copy._nextVersion = _nextVersion;
         return copy;
      }
   }

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportActiveKey(Span<byte> destination, out string keyId, out int bytesWritten)
   {
      keyId = string.Empty;
      bytesWritten = 0;

      lock (_gate)
      {
         if (_disposed)
         {
            return new(TokenError.Create(TokenErrorCode.Disposed, "Symmetric key provider has been disposed."));
         }

         if (string.IsNullOrEmpty(_activeKeyId) || !_keys.TryGetValue(_activeKeyId, out var slot))
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No active symmetric key is configured."));
         }

         if (slot.IsRevoked)
         {
            return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Active key '{_activeKeyId}' has been revoked."));
         }

         if (slot.ExpiresAtUtc.HasValue && _timeProvider.GetUtcNow() >= slot.ExpiresAtUtc.Value)
         {
            return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Active key '{_activeKeyId}' has expired."));
         }

         if (destination.Length < slot.Bytes.Length)
         {
            return new(TokenError.InvalidArgument("Destination buffer is too small for the active symmetric key."));
         }

         slot.Bytes.CopyTo(destination);
         keyId = _activeKeyId;
         bytesWritten = slot.Bytes.Length;
         return new();
      }
   }

   /// <inheritdoc />
   public VoidResult<TokenError> TryExportKey(ReadOnlySpan<char> keyId, Span<byte> destination, out int bytesWritten)
   {
      bytesWritten = 0;

      if (keyId.IsEmpty)
      {
         return new(TokenError.KeyNotFound(string.Empty));
      }

      lock (_gate)
      {
         if (_disposed)
         {
            return new(TokenError.Create(TokenErrorCode.Disposed, "Symmetric key provider has been disposed."));
         }

         var lookup = _keys.GetAlternateLookup<ReadOnlySpan<char>>();

         if (!lookup.TryGetValue(keyId, out var slot))
         {
            return new(TokenError.KeyNotFound(new string(keyId)));
         }

         if (slot.IsRevoked)
         {
            return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Key '{new string(keyId)}' has been revoked."));
         }

         if (slot.ExpiresAtUtc.HasValue && _timeProvider.GetUtcNow() >= slot.ExpiresAtUtc.Value)
         {
            return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{new string(keyId)}' has expired."));
         }

         if (destination.Length < slot.Bytes.Length)
         {
            return new(TokenError.InvalidArgument("Destination buffer is too small for the requested symmetric key."));
         }

         slot.Bytes.CopyTo(destination);
         bytesWritten = slot.Bytes.Length;
         return new();
      }
   }

   /// <inheritdoc />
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

         foreach (var slot in _keys.Values)
         {
            CryptographicOperations.ZeroMemory(slot.Bytes);
            slot.IsRevoked = true;
         }

         _keys.Clear();
      }
   }

   private int PruneExpiredLocked(DateTimeOffset now)
   {
      List<string>? expired = null;

      foreach (var pair in _keys)
      {
         var slot = pair.Value;

         if (!slot.IsRevoked && slot.ExpiresAtUtc.HasValue && now >= slot.ExpiresAtUtc.Value)
         {
            expired ??= new List<string>(4);
            expired.Add(pair.Key);
         }
      }

      if (expired is null)
      {
         return 0;
      }

      var pruned = 0;

      for (var i = 0; i < expired.Count; i++)
      {
         var expiredId = expired[i];

         if (_keys.Remove(expiredId, out var slot))
         {
            CryptographicOperations.ZeroMemory(slot.Bytes);

            if (string.Equals(_activeKeyId, expiredId, StringComparison.Ordinal))
            {
               _activeKeyId = null;
            }

            pruned++;
         }
      }

      return pruned;
   }

   private static void ValidateKeyIdOrPrefix(string value, string paramName, int maxLength = MaxKeyIdLength)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);

      if (value.Length > maxLength)
      {
         throw new ArgumentException($"Key identifier or prefix exceeds {maxLength} characters.", paramName);
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]) || char.IsWhiteSpace(value[i]))
         {
            throw new ArgumentException("Key identifier or prefix cannot contain whitespace or control characters.", paramName);
         }
      }
   }

   private sealed class SymmetricKeySlot(byte[] bytes, DateTimeOffset? expiresAtUtc, bool isRevoked)
   {
      public byte[] Bytes { get; } = bytes;

      public DateTimeOffset? ExpiresAtUtc { get; } = expiresAtUtc;

      public bool IsRevoked { get; set; } = isRevoked;
   }
}
