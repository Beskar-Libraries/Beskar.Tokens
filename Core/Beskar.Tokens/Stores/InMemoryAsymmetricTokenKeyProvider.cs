using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;

namespace Beskar.Tokens.Stores;

/// <summary>
/// Thread-safe, versioned in-memory asymmetric signing and verification key ring supporting
/// ECDSA (P-256 / P-384 / P-521), RSA (2048 / 3072 / 4096), Ed25519, and post-quantum FIPS 204 ML-DSA (44 / 65 / 87)
/// with zero-downtime rotation, revocation, PASETO v3/v4 public signing, and RFC 7517 / AKP JWKS public-key export and import.
/// </summary>
public sealed class InMemoryAsymmetricTokenKeyProvider : IAsymmetricTokenKeyProvider, IDisposable
{
   private static ReadOnlySpan<byte> PasetoV3PublicHeader => "v3.public."u8;

   private const int DisposedBit = int.MinValue;

   /// <summary>Default maximum number of compatible active keys scanned during keyless verification fallback.</summary>
   public const int DefaultMaxKeylessFallbackKeys = 16;

   private readonly ReaderWriterLockSlim _gate = new(LockRecursionPolicy.NoRecursion);
   private readonly Dictionary<string, AsymmetricKeyEntry> _keys = new(StringComparer.Ordinal);
   private readonly TimeProvider _timeProvider;
   private readonly IEd25519Provider _ed25519;
   private readonly int _maxKeys;
   private readonly int _maxKeylessFallbackKeys;
   private int _lockState;

   /// <summary>Initializes a new <see cref="InMemoryAsymmetricTokenKeyProvider"/>.</summary>
   public InMemoryAsymmetricTokenKeyProvider(
      TimeProvider? timeProvider = null,
      IEd25519Provider? ed25519Provider = null,
      int maxKeys = 4096,
      int maxKeylessFallbackKeys = DefaultMaxKeylessFallbackKeys)
   {
      ArgumentOutOfRangeException.ThrowIfNegative(maxKeylessFallbackKeys);

      _timeProvider = timeProvider ?? TimeProvider.System;
      _ed25519 = ed25519Provider ?? Ed25519Provider.Instance;
      _maxKeys = Math.Max(16, maxKeys);
      _maxKeylessFallbackKeys = maxKeylessFallbackKeys;
   }

   /// <summary>Gets the maximum number of compatible keys allowed for keyless fallback verification.</summary>
   public int MaxKeylessFallbackKeys => _maxKeylessFallbackKeys;

   /// <summary>Gets the current number of tracked key entries (including revoked tombstones).</summary>
   public int Count
   {
      get
      {
         if (!TryEnterReadLock())
         {
            return 0;
         }

         try
         {
            return _keys.Count;
         }
         finally
         {
            ExitReadLock();
         }
      }
   }

   /// <summary>Disposes and removes all expired non-revoked keys to reclaim cryptographic handles deterministically.</summary>
   public int PruneExpiredKeys()
   {
      var now = _timeProvider.GetUtcNow();

      if (!TryEnterWriteLock())
      {
         return 0;
      }

      try
      {
         return PruneExpiredLocked(now);
      }
      finally
      {
         ExitWriteLock();
      }
   }

   /// <summary>Generates a new random asymmetric key pair and optionally marks it active for its algorithm family.</summary>
   public AsymmetricPublicKeyInfo GenerateKey(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      bool makeActive = true,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);

      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(lifetime), "Key lifetime must be positive.");
      }

      var now = _timeProvider.GetUtcNow();
      DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);

      switch (algorithm)
      {
         case AsymmetricKeyAlgorithm.EcdsaP256:
            return GenerateEcdsa(keyId, AsymmetricKeyAlgorithm.EcdsaP256, ECCurve.NamedCurves.nistP256, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.EcdsaP384:
            return GenerateEcdsa(keyId, AsymmetricKeyAlgorithm.EcdsaP384, ECCurve.NamedCurves.nistP384, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.EcdsaP521:
            return GenerateEcdsa(keyId, AsymmetricKeyAlgorithm.EcdsaP521, ECCurve.NamedCurves.nistP521, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.Rsa2048:
            return GenerateRsa(keyId, AsymmetricKeyAlgorithm.Rsa2048, 2048, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.Rsa3072:
            return GenerateRsa(keyId, AsymmetricKeyAlgorithm.Rsa3072, 3072, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.Rsa4096:
            return GenerateRsa(keyId, AsymmetricKeyAlgorithm.Rsa4096, 4096, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.Ed25519:
         {
            Span<byte> seed = stackalloc byte[32];

            try
            {
               RandomNumberGenerator.Fill(seed);
               return ImportEd25519Seed(keyId, seed, makeActive, lifetime);
            }
            finally
            {
               CryptographicOperations.ZeroMemory(seed);
            }
         }

         case AsymmetricKeyAlgorithm.MLDsa44:
            return GenerateMLDsa(keyId, AsymmetricKeyAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa44, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.MLDsa65:
            return GenerateMLDsa(keyId, AsymmetricKeyAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa65, makeActive, now, expiresAt);

         case AsymmetricKeyAlgorithm.MLDsa87:
            return GenerateMLDsa(keyId, AsymmetricKeyAlgorithm.MLDsa87, MLDsaAlgorithm.MLDsa87, makeActive, now, expiresAt);

         default:
            throw new ArgumentOutOfRangeException(nameof(algorithm));
      }
   }

   /// <summary>Imports an existing ECDSA PEM private or public key.</summary>
   public AsymmetricPublicKeyInfo ImportEcdsaPem(
      string keyId,
      ReadOnlySpan<char> pem,
      bool makeActive = true,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);

      var hasPrivateKey = InspectPemKeyBlock(pem, PemKeyFamily.Ecdsa);
      var ecdsa = ECDsa.Create();
      var committed = false;

      try
      {
         ecdsa.ImportFromPem(pem);

         var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
         var oidValue = parameters.Curve.Oid?.Value;
         var algorithm = oidValue switch
         {
            "1.2.840.10045.3.1.7" => AsymmetricKeyAlgorithm.EcdsaP256,
            "1.3.132.0.34" => AsymmetricKeyAlgorithm.EcdsaP384,
            "1.3.132.0.35" => AsymmetricKeyAlgorithm.EcdsaP521,
            _ => throw new ArgumentException($"Unsupported ECDSA curve '{oidValue ?? "unknown"}'; only NIST P-256, P-384, and P-521 are supported.", nameof(pem))
         };

         var now = _timeProvider.GetUtcNow();
         DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
         var info = AddEcdsaCore(keyId, algorithm, ecdsa, makeActive && hasPrivateKey, hasPrivateKey, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            ecdsa.Dispose();
         }
      }
   }

   /// <summary>Imports an existing RSA PEM private or public key (minimum 2048-bit modulus enforced).</summary>
   public AsymmetricPublicKeyInfo ImportRsaPem(
      string keyId,
      ReadOnlySpan<char> pem,
      bool makeActive = true,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);

      var hasPrivateKey = InspectPemKeyBlock(pem, PemKeyFamily.Rsa);
      var rsa = RSA.Create();
      var committed = false;

      try
      {
         rsa.ImportFromPem(pem);

         if (rsa.KeySize is < 2048 or > 8192)
         {
            throw new ArgumentException($"RSA key size {rsa.KeySize} bits must be between 2048 and 8192 bits.", nameof(pem));
         }

         var algorithm = rsa.KeySize switch
         {
            >= 4096 => AsymmetricKeyAlgorithm.Rsa4096,
            >= 3072 => AsymmetricKeyAlgorithm.Rsa3072,
            _ => AsymmetricKeyAlgorithm.Rsa2048
         };

         var now = _timeProvider.GetUtcNow();
         DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
         var info = AddRsaCore(keyId, algorithm, rsa, makeActive && hasPrivateKey, hasPrivateKey, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            rsa.Dispose();
         }
      }
   }

   /// <summary>Imports a 32-byte Ed25519 private seed (defensively cloned and zeroed on disposal).</summary>
   public AsymmetricPublicKeyInfo ImportEd25519Seed(
      string keyId,
      ReadOnlySpan<byte> seed32,
      bool makeActive = true,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);

      if (seed32.Length != 32)
      {
         throw new ArgumentException("Ed25519 private seed must be 32 bytes.", nameof(seed32));
      }

      var seedCopy = seed32.ToArray();
      var publicKey = new byte[32];
      var committed = false;

      try
      {
         _ed25519.DerivePublicKey(seedCopy, publicKey);
         var now = _timeProvider.GetUtcNow();
         DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);

         EnterWriteLockOrThrow();

         try
         {
            if (_keys.TryGetValue(keyId, out var existing) && existing.IsRevoked)
            {
               throw new InvalidOperationException($"Revoked key identifier '{keyId}' cannot be reused.");
            }

            if (existing is null)
            {
               EnsureCapacityForInsertLocked(now);
            }

            if (makeActive)
            {
               DemoteActiveSameFamily(AsymmetricKeyAlgorithm.Ed25519);
            }

            if (existing is not null)
            {
               existing.Dispose();
            }

            var entry = new AsymmetricKeyEntry(
               keyId,
               AsymmetricKeyAlgorithm.Ed25519,
               makeActive,
               hasPrivateKey: true,
               now,
               expiresAt,
               publicKey,
               ecdsa: null,
               rsa: null,
               ed25519Seed: seedCopy,
               compressedP384PublicKey: null);

            _keys[keyId] = entry;
            committed = true;
            return entry.ToPublicInfo();
         }
         finally
         {
            ExitWriteLock();
         }
      }
      finally
      {
         if (!committed)
         {
            CryptographicOperations.ZeroMemory(seedCopy);
         }
      }
   }

   /// <summary>Imports a verification-only 32-byte Ed25519 public key.</summary>
   public AsymmetricPublicKeyInfo ImportEd25519PublicKey(
      string keyId,
      ReadOnlySpan<byte> publicKey32,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);

      if (publicKey32.Length != 32)
      {
         throw new ArgumentException("Ed25519 public key must be 32 bytes.", nameof(publicKey32));
      }

      if (!EdwardsPoint25519.TryDecode(publicKey32, out var decodedPoint) || Ed25519Provider.IsSmallOrderPoint(decodedPoint))
      {
         throw new ArgumentException("Ed25519 public key is non-canonical or a small-order torsion point.", nameof(publicKey32));
      }

      var now = _timeProvider.GetUtcNow();
      DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
      var pubCopy = publicKey32.ToArray();

      EnterWriteLockOrThrow();

      try
      {
         if (_keys.TryGetValue(keyId, out var old))
         {
            if (old.IsRevoked)
            {
               throw new InvalidOperationException($"Revoked key identifier '{keyId}' cannot be reused.");
            }

            if (old.HasPrivateKey)
            {
               throw new InvalidOperationException($"Cannot overwrite private signing key '{keyId}' with a public-only key.");
            }

            old.Dispose();
         }
         else
         {
            EnsureCapacityForInsertLocked(now);
         }

         var entry = new AsymmetricKeyEntry(
            keyId,
            AsymmetricKeyAlgorithm.Ed25519,
            isActive: false,
            hasPrivateKey: false,
            now,
            expiresAt,
            pubCopy,
            ecdsa: null,
            rsa: null,
            ed25519Seed: null,
            compressedP384PublicKey: null);

         _keys[keyId] = entry;
         return entry.ToPublicInfo();
      }
      finally
      {
         ExitWriteLock();
      }
   }

   /// <summary>Imports a 32-byte FIPS 204 ML-DSA private seed for signing and verification.</summary>
   public AsymmetricPublicKeyInfo ImportMLDsaSeed(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      ReadOnlySpan<byte> seed32,
      bool makeActive = true,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);

      var mldsaAlg = ResolveMLDsaAlgorithm(algorithm);

      if (seed32.Length != mldsaAlg.PrivateSeedSizeInBytes)
      {
         throw new ArgumentException($"ML-DSA private seed must be {mldsaAlg.PrivateSeedSizeInBytes} bytes.", nameof(seed32));
      }

      EnsureMLDsaSupported();

      var mldsa = MLDsa.ImportMLDsaPrivateSeed(mldsaAlg, seed32);
      var committed = false;

      try
      {
         var now = _timeProvider.GetUtcNow();
         DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
         var info = AddMLDsaCore(keyId, algorithm, mldsa, makeActive, hasPrivateKey: true, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            mldsa.Dispose();
         }
      }
   }

   /// <summary>Imports a verification-only raw FIPS 204 ML-DSA public key.</summary>
   public AsymmetricPublicKeyInfo ImportMLDsaPublicKey(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      ReadOnlySpan<byte> publicKey,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);

      var mldsaAlg = ResolveMLDsaAlgorithm(algorithm);

      if (publicKey.Length != mldsaAlg.PublicKeySizeInBytes)
      {
         throw new ArgumentException($"ML-DSA public key for '{algorithm.ToFastString()}' must be {mldsaAlg.PublicKeySizeInBytes} bytes.", nameof(publicKey));
      }

      EnsureMLDsaSupported();

      var mldsa = MLDsa.ImportMLDsaPublicKey(mldsaAlg, publicKey);
      var committed = false;

      try
      {
         var now = _timeProvider.GetUtcNow();
         DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
         var info = AddMLDsaCore(keyId, algorithm, mldsa, makeActive: false, hasPrivateKey: false, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            mldsa.Dispose();
         }
      }
   }

   /// <summary>Imports an existing FIPS 204 ML-DSA PKCS#8 private or SubjectPublicKeyInfo public PEM key.</summary>
   public AsymmetricPublicKeyInfo ImportMLDsaPem(
      string keyId,
      ReadOnlySpan<char> pem,
      bool makeActive = true,
      TimeSpan? lifetime = null)
   {
      ValidateKeyId(keyId);
      ValidateOptionalLifetime(lifetime);
      EnsureMLDsaSupported();

      var hasPrivateKey = InspectPemKeyBlock(pem, PemKeyFamily.MLDsa);
      var mldsa = MLDsa.ImportFromPem(pem);
      var committed = false;

      try
      {
         var algorithm = MapMLDsaAlgorithm(mldsa.Algorithm);
         var now = _timeProvider.GetUtcNow();
         DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
         var info = AddMLDsaCore(keyId, algorithm, mldsa, makeActive && hasPrivateKey, hasPrivateKey, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            mldsa.Dispose();
         }
      }
   }

   /// <summary>
   /// Imports verification-only public keys from an RFC 7517 JWKS JSON document (<c>{"keys":[...]}</c>) without reflection.
   /// Supports <c>AKP</c> (<c>ML-DSA-44</c>/<c>ML-DSA-65</c>/<c>ML-DSA-87</c>), <c>OKP</c> (<c>Ed25519</c>),
   /// <c>EC</c> (<c>P-256</c>/<c>P-384</c>/<c>P-521</c>), and <c>RSA</c> (minimum 2048-bit).
   /// </summary>
   public Result<int, TokenError> ImportJwksJson(ReadOnlySpan<char> jwksJson, TimeSpan? lifetime = null)
   {
      ValidateOptionalLifetime(lifetime);

      if (jwksJson.IsEmpty)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWKS JSON must not be empty."));
      }

      var byteCount = Encoding.UTF8.GetByteCount(jwksJson);

      if (byteCount > 524_288)
      {
         return new(TokenError.Create(TokenErrorCode.PayloadTooLarge, "JWKS JSON exceeds maximum permitted size."));
      }

      using var utf8Owner = SpanOwner<byte>.Allocate(byteCount);
      var written = Encoding.UTF8.GetBytes(jwksJson, utf8Owner.Span);
      return ImportJwksJson(utf8Owner.Span[..written], lifetime);
   }

   /// <summary>
   /// Imports verification-only public keys from a UTF-8 RFC 7517 JWKS JSON document (<c>{"keys":[...]}</c>) without reflection.
   /// </summary>
   public Result<int, TokenError> ImportJwksJson(ReadOnlySpan<byte> jwksUtf8, TimeSpan? lifetime = null)
   {
      ValidateOptionalLifetime(lifetime);

      if (jwksUtf8.IsEmpty)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWKS JSON must not be empty."));
      }

      if (jwksUtf8.Length > 524_288)
      {
         return new(TokenError.Create(TokenErrorCode.PayloadTooLarge, "JWKS JSON exceeds maximum permitted size."));
      }

      if (!StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(jwksUtf8, maxDepth: 4))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWKS JSON is malformed or contains duplicate keys."));
      }

      var now = _timeProvider.GetUtcNow();
      DateTimeOffset? expiresAt = ComputeExpiry(now, lifetime);
      var foundKeysArray = false;
      var staged = new List<AsymmetricKeyEntry>();
      var seenKeyIds = new HashSet<string>(StringComparer.Ordinal);
      var committed = false;

      try
      {
         var reader = new Utf8JsonReader(jwksUtf8);
         reader.Read();

         while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
         {
            var propName = reader.GetString();
            reader.Read();

            if (!string.Equals(propName, "keys", StringComparison.Ordinal))
            {
               reader.Skip();
               continue;
            }

            if (reader.TokenType != JsonTokenType.StartArray)
            {
               return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWKS 'keys' member must be a JSON array."));
            }

            foundKeysArray = true;

            while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
            {
               if (reader.TokenType != JsonTokenType.StartObject)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "Each JWKS entry must be a JSON object."));
               }

               var entryRes = ParseSingleJwkObject(ref reader, now, expiresAt);

               if (entryRes.Failed)
               {
                  return new(entryRes.Error);
               }

               var entry = entryRes.Success;

               if (entry is null)
               {
                  continue;
               }

               if (!seenKeyIds.Add(entry.KeyId))
               {
                  entry.Dispose();
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWKS document contains duplicate key identifier '{entry.KeyId}'."));
               }

               staged.Add(entry);
            }
         }

         if (!foundKeysArray)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWKS JSON is missing the 'keys' array."));
         }

         if (!TryEnterWriteLock())
         {
            return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
         }

         try
         {

            for (var i = 0; i < staged.Count; i++)
            {
               var candidate = staged[i];

               if (_keys.TryGetValue(candidate.KeyId, out var existing))
               {
                  if (existing.IsRevoked)
                  {
                     return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"JWKS import cannot overwrite revoked key '{candidate.KeyId}'."));
                  }

                  if (existing.HasPrivateKey)
                  {
                     return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"JWKS import cannot overwrite existing private signing key '{candidate.KeyId}'."));
                  }
               }
            }

            List<string>? expiredVerificationKeys = null;
            var survivingCount = 0;

            foreach (var pair in _keys)
            {
               if (seenKeyIds.Contains(pair.Key))
               {
                  continue;
               }

               var entry = pair.Value;

               if (!entry.HasPrivateKey && !entry.IsRevoked && entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               {
                  expiredVerificationKeys ??= new List<string>(4);
                  expiredVerificationKeys.Add(pair.Key);
               }
               else
               {
                  survivingCount++;
               }
            }

            if (survivingCount + staged.Count > _maxKeys)
            {
               return new(TokenError.PayloadTooLarge($"JWKS import would exceed maximum key capacity of {_maxKeys}."));
            }

            if (expiredVerificationKeys is not null)
            {
               for (var i = 0; i < expiredVerificationKeys.Count; i++)
               {
                  var expiredId = expiredVerificationKeys[i];

                  if (_keys.Remove(expiredId, out var expiredEntry))
                  {
                     expiredEntry.Dispose();
                  }
               }
            }

            for (var i = 0; i < staged.Count; i++)
            {
               var candidate = staged[i];

               if (_keys.TryGetValue(candidate.KeyId, out var existing))
               {
                  existing.Dispose();
               }

               _keys[candidate.KeyId] = candidate;
            }

            committed = true;
            return new(staged.Count);
         }
         finally
         {
            ExitWriteLock();
         }
      }
      catch (Exception ex) when (ex is JsonException or InvalidOperationException)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWKS JSON is malformed."));
      }
      finally
      {
         if (!committed)
         {
            for (var i = 0; i < staged.Count; i++)
            {
               staged[i].Dispose();
            }
         }
      }
   }

   /// <summary>Revokes a specific key and immediately disposes/zeroes its private key material.</summary>
   public bool RevokeKey(string keyId)
   {
      if (string.IsNullOrWhiteSpace(keyId))
      {
         return false;
      }

      EnterWriteLockOrThrow();

      try
      {
         if (!_keys.TryGetValue(keyId, out var entry))
         {
            return false;
         }

         entry.RevokeAndDispose();
         return true;
      }
      finally
      {
         ExitWriteLock();
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TrySignJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<byte> data,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      signatureLength = 0;

      if (!TryEnterReadLock())
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
      }

      try
      {
         var entryResult = ResolveSigningEntry(algorithm, requestedKeyId);

         if (entryResult.Failed)
         {
            return new(entryResult.Error);
         }

         var entry = entryResult.Success;

         if (entry.Ecdsa is not null)
         {
            var hash = GetHashAlgorithm(algorithm);

            try
            {
               bool signed;

               lock (entry.CryptoGate)
               {
                  signed = entry.Ecdsa.TrySignData(data, signatureDestination, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out signatureLength);
               }

               if (!signed)
               {
                  return new(TokenError.InvalidArgument("Signature destination buffer is too small for ECDSA signature."));
               }
            }
            catch (CryptographicException)
            {
               signatureLength = 0;
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' does not contain a usable private signing key."));
            }

            return new(entry.KeyId);
         }

         if (entry.Rsa is not null)
         {
            var hash = GetHashAlgorithm(algorithm);
            var padding = IsRsaPss(algorithm) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;

            try
            {
               bool signed;

               lock (entry.CryptoGate)
               {
                  signed = entry.Rsa.TrySignData(data, signatureDestination, hash, padding, out signatureLength);
               }

               if (!signed)
               {
                  return new(TokenError.InvalidArgument("Signature destination buffer is too small for RSA signature."));
               }
            }
            catch (CryptographicException)
            {
               signatureLength = 0;
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' does not contain a usable private signing key."));
            }

            return new(entry.KeyId);
         }

         if (entry.Ed25519Seed is not null && algorithm == JwtAlgorithm.EdDSA)
         {
            if (signatureDestination.Length < 64)
            {
               return new(TokenError.InvalidArgument("Signature destination buffer is too small for EdDSA signature."));
            }

            _ed25519.Sign(entry.Ed25519Seed, entry.PublicKeyBytes, data, signatureDestination[..64]);
            signatureLength = 64;
            return new(entry.KeyId);
         }

         if (entry.MLDsa is not null && IsMLDsaJwtAlgorithm(algorithm))
         {
            if (!MLDsa.IsSupported)
            {
               return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "ML-DSA (FIPS 204) is not supported by the current operating system cryptographic provider."));
            }

            var expectedLen = entry.MLDsa.Algorithm.SignatureSizeInBytes;

            if (signatureDestination.Length < expectedLen)
            {
               return new(TokenError.InvalidArgument("Signature destination buffer is too small for ML-DSA signature."));
            }

            try
            {
               lock (entry.CryptoGate)
               {
                  entry.MLDsa.SignData(data, signatureDestination[..expectedLen]);
               }

               signatureLength = expectedLen;
               return new(entry.KeyId);
            }
            catch (CryptographicException)
            {
               signatureLength = 0;
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' does not contain a usable ML-DSA private signing key."));
            }
         }

         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, $"Key '{entry.KeyId}' cannot sign JWT algorithm '{algorithm.ToFastString()}'."));
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TryVerifyJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> data,
      ReadOnlySpan<byte> signature)
   {
      var now = _timeProvider.GetUtcNow();

      if (!TryEnterReadLock())
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
      }

      try
      {
         if (!keyId.IsEmpty)
         {
            var lookup = _keys.GetAlternateLookup<ReadOnlySpan<char>>();

            if (!lookup.TryGetValue(keyId, out var entry))
            {
               return new(TokenError.KeyNotFound(new string(keyId)));
            }

            if (entry.IsRevoked)
            {
               return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Key '{entry.KeyId}' has been revoked."));
            }

            if (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
            {
               return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{entry.KeyId}' has expired."));
            }

            if (!IsCompatibleWithJwt(entry, algorithm))
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' is not compatible with '{algorithm.ToFastString()}'."));
            }

            return VerifyJwtEntry(entry, algorithm, data, signature)
               ? new Result<string, TokenError>(entry.KeyId)
               : new Result<string, TokenError>(TokenError.InvalidSignature());
         }

         if (_maxKeylessFallbackKeys == 0)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "Key identifier (kid) is required because keyless verification fallback is disabled."));
         }

         var compatibleCount = 0;

         foreach (var entry in _keys.Values)
         {
            if (entry.IsRevoked
               || (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               || !IsCompatibleWithJwt(entry, algorithm))
            {
               continue;
            }

            if (++compatibleCount > _maxKeylessFallbackKeys)
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"Key identifier (kid) is required when more than {_maxKeylessFallbackKeys} compatible verification keys are registered."));
            }
         }

         foreach (var entry in _keys.Values)
         {
            if (entry.IsRevoked
               || (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               || !IsCompatibleWithJwt(entry, algorithm))
            {
               continue;
            }

            if (VerifyJwtEntry(entry, algorithm, data, signature))
            {
               return new(entry.KeyId);
            }
         }

         return new(TokenError.InvalidSignature());
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TrySignPasetoV3Public(
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      signatureLength = 0;

      if (signatureDestination.Length < 96)
      {
         return new(TokenError.InvalidArgument("PASETO v3.public requires a 96-byte signature destination."));
      }

      if (!TryEnterReadLock())
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
      }

      try
      {
         var entryResult = ResolveSigningEntry(JwtAlgorithm.ES384, requestedKeyId);

         if (entryResult.Failed)
         {
            return new(entryResult.Error);
         }

         var entry = entryResult.Success;

         if (entry.Ecdsa is null || entry.CompressedP384PublicKey is null)
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' is not an ECDSA P-384 signing key."));
         }

         var paeLen = PasetoPae.ComputeLength(
            entry.CompressedP384PublicKey,
            PasetoV3PublicHeader,
            message,
            footer,
            implicitAssertion);

         using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

         try
         {
            PasetoPae.Encode(
               paeOwner.Span,
               entry.CompressedP384PublicKey,
               PasetoV3PublicHeader,
               message,
               footer,
               implicitAssertion);

            bool signed;

            lock (entry.CryptoGate)
            {
               signed = entry.Ecdsa.TrySignData(paeOwner.Span, signatureDestination[..96], HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out signatureLength);
            }

            if (!signed || signatureLength != 96)
            {
               signatureLength = 0;
               return new(TokenError.Create(TokenErrorCode.InvalidSignature, "Failed to compute PASETO v3.public signature."));
            }
         }
         catch (CryptographicException)
         {
            signatureLength = 0;
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' does not contain a usable P-384 private key."));
         }
         finally
         {
            CryptographicOperations.ZeroMemory(paeOwner.Span);
         }

         return new(entry.KeyId);
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TryVerifyPasetoV3Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      ReadOnlySpan<byte> signature)
   {
      if (signature.Length != 96)
      {
         return new(TokenError.InvalidSignature("PASETO v3.public signature must be 96 bytes."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!TryEnterReadLock())
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
      }

      try
      {
         if (!keyId.IsEmpty)
         {
            var lookup = _keys.GetAlternateLookup<ReadOnlySpan<char>>();

            if (!lookup.TryGetValue(keyId, out var entry))
            {
               return new(TokenError.KeyNotFound(new string(keyId)));
            }

            if (entry.IsRevoked)
            {
               return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Key '{entry.KeyId}' has been revoked."));
            }

            if (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
            {
               return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{entry.KeyId}' has expired."));
            }

            if (entry.PinnedJwtAlgorithm.HasValue)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' is pinned to JWT verification and cannot be used for PASETO v3.public."));
            }

            if (entry.Ecdsa is null || entry.CompressedP384PublicKey is null)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' is not an ECDSA P-384 key."));
            }

            return VerifyPasetoV3Entry(entry, message, footer, implicitAssertion, signature)
               ? new Result<string, TokenError>(entry.KeyId)
               : new Result<string, TokenError>(TokenError.InvalidSignature());
         }

         if (_maxKeylessFallbackKeys == 0)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "Key identifier (kid) is required because keyless verification fallback is disabled."));
         }

         var compatibleCount = 0;

         foreach (var entry in _keys.Values)
         {
            if (entry.IsRevoked
               || entry.PinnedJwtAlgorithm.HasValue
               || (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               || entry.Ecdsa is null
               || entry.CompressedP384PublicKey is null)
            {
               continue;
            }

            if (++compatibleCount > _maxKeylessFallbackKeys)
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"Key identifier (kid) is required when more than {_maxKeylessFallbackKeys} compatible verification keys are registered."));
            }
         }

         foreach (var entry in _keys.Values)
         {
            if (entry.IsRevoked
               || entry.PinnedJwtAlgorithm.HasValue
               || (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               || entry.Ecdsa is null
               || entry.CompressedP384PublicKey is null)
            {
               continue;
            }

            if (VerifyPasetoV3Entry(entry, message, footer, implicitAssertion, signature))
            {
               return new(entry.KeyId);
            }
         }

         return new(TokenError.InvalidSignature());
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TrySignPasetoV4Public(
      ReadOnlySpan<byte> preAuthData,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      signatureLength = 0;

      if (signatureDestination.Length < 64)
      {
         return new(TokenError.InvalidArgument("PASETO v4.public requires a 64-byte signature destination."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!TryEnterReadLock())
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
      }

      try
      {
         AsymmetricKeyEntry? selected = null;

         if (!string.IsNullOrEmpty(requestedKeyId))
         {
            if (!_keys.TryGetValue(requestedKeyId, out selected))
            {
               return new(TokenError.KeyNotFound(requestedKeyId));
            }
         }
         else
         {
            foreach (var entry in _keys.Values)
            {
               if (entry.Algorithm == AsymmetricKeyAlgorithm.Ed25519 && entry.IsActive && !entry.IsRevoked)
               {
                  selected = entry;
                  break;
               }
            }
         }

         if (selected is null)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No active Ed25519 signing key is configured."));
         }

         if (selected.IsRevoked)
         {
            return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Key '{selected.KeyId}' has been revoked."));
         }

         if (selected.ExpiresAtUtc.HasValue && now >= selected.ExpiresAtUtc.Value)
         {
            return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{selected.KeyId}' has expired."));
         }

         if (selected.Ed25519Seed is null)
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{selected.KeyId}' does not hold an Ed25519 private key."));
         }

         _ed25519.Sign(selected.Ed25519Seed, selected.PublicKeyBytes, preAuthData, signatureDestination[..64]);
         signatureLength = 64;
         return new(selected.KeyId);
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TryVerifyPasetoV4Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> preAuthData,
      ReadOnlySpan<byte> signature)
   {
      if (signature.Length != 64)
      {
         return new(TokenError.InvalidSignature("PASETO v4.public signature must be 64 bytes."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!TryEnterReadLock())
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Asymmetric key provider has been disposed."));
      }

      try
      {
         if (!keyId.IsEmpty)
         {
            var lookup = _keys.GetAlternateLookup<ReadOnlySpan<char>>();

            if (!lookup.TryGetValue(keyId, out var entry))
            {
               return new(TokenError.KeyNotFound(new string(keyId)));
            }

            if (entry.IsRevoked)
            {
               return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Key '{entry.KeyId}' has been revoked."));
            }

            if (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
            {
               return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{entry.KeyId}' has expired."));
            }

            if (entry.PinnedJwtAlgorithm.HasValue)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' is pinned to JWT verification and cannot be used for PASETO v4.public."));
            }

            if (entry.Algorithm != AsymmetricKeyAlgorithm.Ed25519)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{entry.KeyId}' is not an Ed25519 key."));
            }

            return _ed25519.Verify(entry.PublicKeyBytes, preAuthData, signature)
               ? new Result<string, TokenError>(entry.KeyId)
               : new Result<string, TokenError>(TokenError.InvalidSignature());
         }

         if (_maxKeylessFallbackKeys == 0)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "Key identifier (kid) is required because keyless verification fallback is disabled."));
         }

         var compatibleCount = 0;

         foreach (var entry in _keys.Values)
         {
            if (entry.IsRevoked
               || entry.PinnedJwtAlgorithm.HasValue
               || (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               || entry.Algorithm != AsymmetricKeyAlgorithm.Ed25519)
            {
               continue;
            }

            if (++compatibleCount > _maxKeylessFallbackKeys)
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"Key identifier (kid) is required when more than {_maxKeylessFallbackKeys} compatible verification keys are registered."));
            }
         }

         foreach (var entry in _keys.Values)
         {
            if (entry.IsRevoked
               || entry.PinnedJwtAlgorithm.HasValue
               || (entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
               || entry.Algorithm != AsymmetricKeyAlgorithm.Ed25519)
            {
               continue;
            }

            if (_ed25519.Verify(entry.PublicKeyBytes, preAuthData, signature))
            {
               return new(entry.KeyId);
            }
         }

         return new(TokenError.InvalidSignature());
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public IReadOnlyList<AsymmetricPublicKeyInfo> GetPublicKeys()
   {
      var now = _timeProvider.GetUtcNow();

      if (!TryEnterReadLock())
      {
         return [];
      }

      try
      {
         var list = new List<AsymmetricPublicKeyInfo>(_keys.Count);

         foreach (var entry in _keys.Values)
         {
            if (!entry.IsRevoked && (!entry.ExpiresAtUtc.HasValue || now < entry.ExpiresAtUtc.Value))
            {
               list.Add(entry.ToPublicInfo());
            }
         }

         return list;
      }
      finally
      {
         ExitReadLock();
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      while (true)
      {
         var state = Volatile.Read(ref _lockState);

         if ((state & DisposedBit) != 0)
         {
            return;
         }

         if (Interlocked.CompareExchange(ref _lockState, (state | DisposedBit) + 1, state) == state)
         {
            break;
         }
      }

      try
      {
         _gate.EnterWriteLock();

         try
         {
            foreach (var entry in _keys.Values)
            {
               try
               {
                  entry.Dispose();
               }
               catch
               {
                  // ignored
               }
            }

            _keys.Clear();
         }
         finally
         {
            _gate.ExitWriteLock();
         }
      }
      finally
      {
         EndLockUse();
      }
   }

   private bool IsDisposed => (Volatile.Read(ref _lockState) & DisposedBit) != 0;

   private bool TryBeginLockUse()
   {
      while (true)
      {
         var state = Volatile.Read(ref _lockState);

         if ((state & DisposedBit) != 0)
         {
            return false;
         }

         if (Interlocked.CompareExchange(ref _lockState, state + 1, state) == state)
         {
            return true;
         }
      }
   }

   private void EndLockUse()
   {
      if (Interlocked.Decrement(ref _lockState) == DisposedBit)
      {
         _gate.Dispose();
      }
   }

   private bool TryEnterReadLock()
   {
      if (!TryBeginLockUse())
      {
         return false;
      }

      _gate.EnterReadLock();

      if (IsDisposed)
      {
         ExitReadLock();
         return false;
      }

      return true;
   }

   private void ExitReadLock()
   {
      _gate.ExitReadLock();
      EndLockUse();
   }

   private bool TryEnterWriteLock()
   {
      if (!TryBeginLockUse())
      {
         return false;
      }

      _gate.EnterWriteLock();

      if (IsDisposed)
      {
         ExitWriteLock();
         return false;
      }

      return true;
   }

   private void ExitWriteLock()
   {
      _gate.ExitWriteLock();
      EndLockUse();
   }

   private void EnterWriteLockOrThrow()
   {
      if (!TryEnterWriteLock())
      {
         throw new ObjectDisposedException(nameof(InMemoryAsymmetricTokenKeyProvider));
      }
   }

   private void EnsureCapacityForInsertLocked(DateTimeOffset now)
   {
      if (_keys.Count < _maxKeys)
      {
         return;
      }

      PruneExpiredLocked(now);

      if (_keys.Count >= _maxKeys)
      {
         throw new InvalidOperationException($"Asymmetric key provider has reached its maximum capacity of {_maxKeys} keys.");
      }
   }

   private int PruneExpiredLocked(DateTimeOffset now)
   {
      List<string>? expired = null;

      foreach (var pair in _keys)
      {
         var entry = pair.Value;

         if (!entry.IsRevoked && entry.ExpiresAtUtc.HasValue && now >= entry.ExpiresAtUtc.Value)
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
         if (_keys.Remove(expired[i], out var entry))
         {
            entry.Dispose();
            pruned++;
         }
      }

      return pruned;
   }

   private AsymmetricPublicKeyInfo GenerateEcdsa(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      ECCurve curve,
      bool makeActive,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      var ecdsa = ECDsa.Create(curve);
      var committed = false;

      try
      {
         var info = AddEcdsaCore(keyId, algorithm, ecdsa, makeActive, hasPrivateKey: true, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            ecdsa.Dispose();
         }
      }
   }

   private AsymmetricPublicKeyInfo GenerateRsa(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      int keySizeBits,
      bool makeActive,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      var rsa = RSA.Create(keySizeBits);
      var committed = false;

      try
      {
         var info = AddRsaCore(keyId, algorithm, rsa, makeActive, hasPrivateKey: true, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            rsa.Dispose();
         }
      }
   }

   private AsymmetricPublicKeyInfo AddEcdsaCore(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      ECDsa ecdsa,
      bool makeActive,
      bool hasPrivateKey,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      var spki = ecdsa.ExportSubjectPublicKeyInfo();
      byte[]? compressedP384 = algorithm == AsymmetricKeyAlgorithm.EcdsaP384
         ? ExportCompressedP384PublicKey(ecdsa)
         : null;

      EnterWriteLockOrThrow();

      try
      {
         if (_keys.TryGetValue(keyId, out var existing))
         {
            if (existing.IsRevoked)
            {
               throw new InvalidOperationException($"Revoked key identifier '{keyId}' cannot be reused.");
            }

            if (!hasPrivateKey && existing.HasPrivateKey)
            {
               throw new InvalidOperationException($"Cannot overwrite private signing key '{keyId}' with a public-only key.");
            }
         }
         else
         {
            EnsureCapacityForInsertLocked(now);
         }

         if (makeActive)
         {
            DemoteActiveSameFamily(algorithm);
         }

         if (existing is not null)
         {
            existing.Dispose();
         }

         var entry = new AsymmetricKeyEntry(
            keyId,
            algorithm,
            makeActive,
            hasPrivateKey,
            now,
            expiresAt,
            spki,
            ecdsa,
            rsa: null,
            ed25519Seed: null,
            compressedP384);

         _keys[keyId] = entry;
         return entry.ToPublicInfo();
      }
      finally
      {
         ExitWriteLock();
      }
   }

   private AsymmetricPublicKeyInfo AddRsaCore(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      RSA rsa,
      bool makeActive,
      bool hasPrivateKey,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      var spki = rsa.ExportSubjectPublicKeyInfo();

      EnterWriteLockOrThrow();

      try
      {
         if (_keys.TryGetValue(keyId, out var existing))
         {
            if (existing.IsRevoked)
            {
               throw new InvalidOperationException($"Revoked key identifier '{keyId}' cannot be reused.");
            }

            if (!hasPrivateKey && existing.HasPrivateKey)
            {
               throw new InvalidOperationException($"Cannot overwrite private signing key '{keyId}' with a public-only key.");
            }
         }
         else
         {
            EnsureCapacityForInsertLocked(now);
         }

         if (makeActive)
         {
            DemoteActiveRsaFamily();
         }

         if (existing is not null)
         {
            existing.Dispose();
         }

         var entry = new AsymmetricKeyEntry(
            keyId,
            algorithm,
            makeActive,
            hasPrivateKey,
            now,
            expiresAt,
            spki,
            ecdsa: null,
            rsa,
            ed25519Seed: null,
            compressedP384PublicKey: null);

         _keys[keyId] = entry;
         return entry.ToPublicInfo();
      }
      finally
      {
         ExitWriteLock();
      }
   }

   private static void ValidateOptionalLifetime(TimeSpan? lifetime)
   {
      if (lifetime.HasValue && lifetime.Value <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(lifetime), "Key lifetime must be positive.");
      }
   }

   private static DateTimeOffset? ComputeExpiry(DateTimeOffset now, TimeSpan? lifetime)
   {
      if (!lifetime.HasValue)
      {
         return null;
      }

      return lifetime.Value > DateTimeOffset.MaxValue - now
         ? DateTimeOffset.MaxValue
         : now.Add(lifetime.Value);
   }

   private static bool InspectPemKeyBlock(ReadOnlySpan<char> pem, PemKeyFamily family)
   {
      var remaining = pem;
      var privateBlocks = 0;
      var publicBlocks = 0;

      while (PemEncoding.TryFind(remaining, out var fields))
      {
         var label = remaining[fields.Label];

         var isGenericPrivate = label.SequenceEqual("PRIVATE KEY") || label.SequenceEqual("ENCRYPTED PRIVATE KEY");
         var isEcPrivate = label.SequenceEqual("EC PRIVATE KEY");
         var isRsaPrivate = label.SequenceEqual("RSA PRIVATE KEY");
         var isSpkiPublic = label.SequenceEqual("PUBLIC KEY");
         var isRsaPublic = label.SequenceEqual("RSA PUBLIC KEY");

         if (isGenericPrivate)
         {
            privateBlocks++;
         }
         else if (isEcPrivate)
         {
            if (family != PemKeyFamily.Ecdsa)
            {
               throw new ArgumentException("PEM contains an EC PRIVATE KEY block which is incompatible with the requested algorithm.", nameof(pem));
            }

            privateBlocks++;
         }
         else if (isRsaPrivate)
         {
            if (family != PemKeyFamily.Rsa)
            {
               throw new ArgumentException("PEM contains an RSA PRIVATE KEY block which is incompatible with the requested algorithm.", nameof(pem));
            }

            privateBlocks++;
         }
         else if (isSpkiPublic)
         {
            publicBlocks++;
         }
         else if (isRsaPublic)
         {
            if (family != PemKeyFamily.Rsa)
            {
               throw new ArgumentException("PEM contains an RSA PUBLIC KEY block which is incompatible with the requested algorithm.", nameof(pem));
            }

            publicBlocks++;
         }

         remaining = remaining[fields.Location.End..];
      }

      if (privateBlocks > 0 && publicBlocks > 0)
      {
         throw new ArgumentException("PEM cannot contain both private and public key blocks.", nameof(pem));
      }

      if (privateBlocks > 1 || publicBlocks > 1)
      {
         throw new ArgumentException("PEM cannot contain multiple key blocks.", nameof(pem));
      }

      return privateBlocks == 1;
   }

   private enum PemKeyFamily
   {
      Ecdsa,
      Rsa,
      MLDsa
   }

   private static void ValidateKeyId(string keyId)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      if (!IsValidKeyIdSpan(keyId.AsSpan()))
      {
         throw new ArgumentException("Key identifier must be 1..128 non-whitespace, non-control characters.", nameof(keyId));
      }
   }

   private static bool IsValidKeyIdSpan(ReadOnlySpan<char> keyId)
   {
      if (keyId.IsEmpty || keyId.Length > 128)
      {
         return false;
      }

      for (var i = 0; i < keyId.Length; i++)
      {
         if (char.IsControl(keyId[i]) || char.IsWhiteSpace(keyId[i]))
         {
            return false;
         }
      }

      return true;
   }

   private void DemoteActiveSameFamily(AsymmetricKeyAlgorithm algorithm)
   {
      foreach (var entry in _keys.Values)
      {
         if (entry.Algorithm == algorithm)
         {
            entry.IsActive = false;
         }
      }
   }

   private void DemoteActiveRsaFamily()
   {
      foreach (var entry in _keys.Values)
      {
         if (entry.Algorithm is AsymmetricKeyAlgorithm.Rsa2048 or AsymmetricKeyAlgorithm.Rsa3072 or AsymmetricKeyAlgorithm.Rsa4096)
         {
            entry.IsActive = false;
         }
      }
   }

   private Result<AsymmetricKeyEntry, TokenError> ResolveSigningEntry(JwtAlgorithm algorithm, string? requestedKeyId)
   {
      AsymmetricKeyEntry? selected = null;

      if (!string.IsNullOrEmpty(requestedKeyId))
      {
         if (!_keys.TryGetValue(requestedKeyId, out selected))
         {
            return new(TokenError.KeyNotFound(requestedKeyId));
         }
      }
      else
      {
         foreach (var entry in _keys.Values)
         {
            if (entry.IsActive && entry.HasPrivateKey && !entry.IsRevoked && IsCompatibleWithJwt(entry.Algorithm, algorithm))
            {
               selected = entry;
               break;
            }
         }
      }

      if (selected is null)
      {
         return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"No active signing key found for '{algorithm.ToFastString()}'."));
      }

      if (selected.IsRevoked)
      {
         return new(TokenError.Create(TokenErrorCode.KeyRevoked, $"Signing key '{selected.KeyId}' has been revoked."));
      }

      if (selected.ExpiresAtUtc.HasValue && _timeProvider.GetUtcNow() >= selected.ExpiresAtUtc.Value)
      {
         return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Signing key '{selected.KeyId}' has expired."));
      }

      if (!selected.HasPrivateKey)
      {
         return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{selected.KeyId}' is verification-only and does not hold a private signing key."));
      }

      if (!IsCompatibleWithJwt(selected.Algorithm, algorithm))
      {
         return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Key '{selected.KeyId}' is incompatible with '{algorithm.ToFastString()}'."));
      }

      return new(selected);
   }

   private bool VerifyJwtEntry(
      AsymmetricKeyEntry entry,
      JwtAlgorithm algorithm,
      ReadOnlySpan<byte> data,
      ReadOnlySpan<byte> signature)
   {
      if (algorithm == JwtAlgorithm.EdDSA && entry.Algorithm == AsymmetricKeyAlgorithm.Ed25519)
      {
         return signature.Length == 64 && _ed25519.Verify(entry.PublicKeyBytes, data, signature);
      }

      if (entry.Ecdsa is not null)
      {
         var expectedLen = algorithm switch
         {
            JwtAlgorithm.ES256 => 64,
            JwtAlgorithm.ES384 => 96,
            JwtAlgorithm.ES512 => 132,
            _ => -1
         };

         if (signature.Length != expectedLen)
         {
            return false;
         }

         lock (entry.CryptoGate)
         {
            return entry.Ecdsa.VerifyData(data, signature, GetHashAlgorithm(algorithm), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
         }
      }

      if (entry.Rsa is not null)
      {
         var padding = IsRsaPss(algorithm) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;

         lock (entry.CryptoGate)
         {
            return entry.Rsa.VerifyData(data, signature, GetHashAlgorithm(algorithm), padding);
         }
      }

      if (entry.MLDsa is not null && IsMLDsaJwtAlgorithm(algorithm))
      {
         if (!MLDsa.IsSupported || signature.Length != entry.MLDsa.Algorithm.SignatureSizeInBytes)
         {
            return false;
         }

         lock (entry.CryptoGate)
         {
            return entry.MLDsa.VerifyData(data, signature);
         }
      }

      return false;
   }

   private static bool VerifyPasetoV3Entry(
      AsymmetricKeyEntry entry,
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      ReadOnlySpan<byte> signature)
   {
      var paeLen = PasetoPae.ComputeLength(
         entry.CompressedP384PublicKey!,
         PasetoV3PublicHeader,
         message,
         footer,
         implicitAssertion);

      using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

      try
      {
         PasetoPae.Encode(
            paeOwner.Span,
            entry.CompressedP384PublicKey!,
            PasetoV3PublicHeader,
            message,
            footer,
            implicitAssertion);

         lock (entry.CryptoGate)
         {
            return entry.Ecdsa!.VerifyData(paeOwner.Span, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(paeOwner.Span);
      }
   }

   internal static byte[] ExportCompressedP384PublicKey(ECDsa ecdsa)
   {
      var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
      var x = parameters.Q.X ?? throw new CryptographicException("ECDSA P-384 public key X coordinate is missing.");
      var y = parameters.Q.Y ?? throw new CryptographicException("ECDSA P-384 public key Y coordinate is missing.");

      var compressed = new byte[49];
      compressed[0] = (byte)((y[^1] & 1) == 0 ? 0x02 : 0x03);

      var offset = 48 - x.Length;

      if (offset < 0)
      {
         throw new CryptographicException("ECDSA P-384 X coordinate exceeds 48 bytes.");
      }

      x.CopyTo(compressed, 1 + offset);
      return compressed;
   }

   private static bool IsCompatibleWithJwt(AsymmetricKeyEntry entry, JwtAlgorithm jwtAlgorithm)
   {
      if (entry.PinnedJwtAlgorithm.HasValue && entry.PinnedJwtAlgorithm.Value != jwtAlgorithm)
      {
         return false;
      }

      return IsCompatibleWithJwt(entry.Algorithm, jwtAlgorithm);
   }

   private static bool IsCompatibleWithJwt(AsymmetricKeyAlgorithm keyAlgorithm, JwtAlgorithm jwtAlgorithm)
      => jwtAlgorithm switch
      {
         JwtAlgorithm.ES256 => keyAlgorithm == AsymmetricKeyAlgorithm.EcdsaP256,
         JwtAlgorithm.ES384 => keyAlgorithm == AsymmetricKeyAlgorithm.EcdsaP384,
         JwtAlgorithm.ES512 => keyAlgorithm == AsymmetricKeyAlgorithm.EcdsaP521,
         JwtAlgorithm.EdDSA => keyAlgorithm == AsymmetricKeyAlgorithm.Ed25519,
         JwtAlgorithm.MLDsa44 => keyAlgorithm == AsymmetricKeyAlgorithm.MLDsa44,
         JwtAlgorithm.MLDsa65 => keyAlgorithm == AsymmetricKeyAlgorithm.MLDsa65,
         JwtAlgorithm.MLDsa87 => keyAlgorithm == AsymmetricKeyAlgorithm.MLDsa87,
         JwtAlgorithm.RS256 or JwtAlgorithm.RS384 or JwtAlgorithm.RS512
            or JwtAlgorithm.PS256 or JwtAlgorithm.PS384 or JwtAlgorithm.PS512
            => keyAlgorithm is AsymmetricKeyAlgorithm.Rsa2048 or AsymmetricKeyAlgorithm.Rsa3072 or AsymmetricKeyAlgorithm.Rsa4096,
         _ => false
      };

   private static bool IsMLDsaJwtAlgorithm(JwtAlgorithm algorithm)
      => algorithm is JwtAlgorithm.MLDsa44 or JwtAlgorithm.MLDsa65 or JwtAlgorithm.MLDsa87;

   private static MLDsaAlgorithm ResolveMLDsaAlgorithm(AsymmetricKeyAlgorithm algorithm)
      => algorithm switch
      {
         AsymmetricKeyAlgorithm.MLDsa44 => MLDsaAlgorithm.MLDsa44,
         AsymmetricKeyAlgorithm.MLDsa65 => MLDsaAlgorithm.MLDsa65,
         AsymmetricKeyAlgorithm.MLDsa87 => MLDsaAlgorithm.MLDsa87,
         _ => throw new ArgumentOutOfRangeException(nameof(algorithm), "Algorithm must be MLDsa44, MLDsa65, or MLDsa87.")
      };

   private static AsymmetricKeyAlgorithm MapMLDsaAlgorithm(MLDsaAlgorithm algorithm)
   {
      if (algorithm == MLDsaAlgorithm.MLDsa44)
      {
         return AsymmetricKeyAlgorithm.MLDsa44;
      }

      if (algorithm == MLDsaAlgorithm.MLDsa65)
      {
         return AsymmetricKeyAlgorithm.MLDsa65;
      }

      if (algorithm == MLDsaAlgorithm.MLDsa87)
      {
         return AsymmetricKeyAlgorithm.MLDsa87;
      }

      throw new ArgumentException($"Unsupported ML-DSA algorithm '{algorithm.Name}'.", nameof(algorithm));
   }

   private static void EnsureMLDsaSupported()
   {
      if (!MLDsa.IsSupported)
      {
         throw new PlatformNotSupportedException("ML-DSA (FIPS 204) is not supported by the current operating system cryptographic provider.");
      }
   }

   private AsymmetricPublicKeyInfo GenerateMLDsa(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      MLDsaAlgorithm mldsaAlgorithm,
      bool makeActive,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      EnsureMLDsaSupported();

      var mldsa = MLDsa.GenerateKey(mldsaAlgorithm);
      var committed = false;

      try
      {
         var info = AddMLDsaCore(keyId, algorithm, mldsa, makeActive, hasPrivateKey: true, now, expiresAt);
         committed = true;
         return info;
      }
      finally
      {
         if (!committed)
         {
            mldsa.Dispose();
         }
      }
   }

   private AsymmetricPublicKeyInfo AddMLDsaCore(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      MLDsa mldsa,
      bool makeActive,
      bool hasPrivateKey,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      var publicKey = mldsa.ExportMLDsaPublicKey();

      EnterWriteLockOrThrow();

      try
      {
         if (_keys.TryGetValue(keyId, out var existing))
         {
            if (existing.IsRevoked)
            {
               throw new InvalidOperationException($"Revoked key identifier '{keyId}' cannot be reused.");
            }

            if (!hasPrivateKey && existing.HasPrivateKey)
            {
               throw new InvalidOperationException($"Cannot overwrite private signing key '{keyId}' with a public-only key.");
            }
         }
         else
         {
            EnsureCapacityForInsertLocked(now);
         }

         if (makeActive)
         {
            DemoteActiveSameFamily(algorithm);
         }

         if (existing is not null)
         {
            existing.Dispose();
         }

         var entry = new AsymmetricKeyEntry(
            keyId,
            algorithm,
            makeActive,
            hasPrivateKey,
            now,
            expiresAt,
            publicKey,
            ecdsa: null,
            rsa: null,
            ed25519Seed: null,
            compressedP384PublicKey: null,
            mldsa);

         _keys[keyId] = entry;
         return entry.ToPublicInfo();
      }
      finally
      {
         ExitWriteLock();
      }
   }

   private static Result<AsymmetricKeyEntry?, TokenError> ParseSingleJwkObject(
      ref Utf8JsonReader reader,
      DateTimeOffset now,
      DateTimeOffset? expiresAt)
   {
      string? kty = null;
      string? use = null;
      string? kid = null;
      string? alg = null;
      string? crv = null;
      string? pub = null;
      string? x = null;
      string? y = null;
      string? n = null;
      string? e = null;
      var hasUse = false;
      var hasAlg = false;
      var hasKeyOps = false;
      var hasVerifyOp = false;

      while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
      {
         var name = reader.GetString();
         reader.Read();

         switch (name)
         {
            case "kty":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'kty' must be a string."));
               }

               kty = reader.GetString();
               break;

            case "use":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'use' must be a string."));
               }

               hasUse = true;
               use = reader.GetString();
               break;

            case "key_ops":
               if (reader.TokenType != JsonTokenType.StartArray)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'key_ops' must be a JSON array of strings."));
               }

               hasKeyOps = true;

               while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
               {
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'key_ops' entries must be strings."));
                  }

                  if (string.Equals(reader.GetString(), "verify", StringComparison.Ordinal))
                  {
                     hasVerifyOp = true;
                  }
               }

               break;

            case "kid":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'kid' must be a string."));
               }

               kid = reader.GetString();
               break;

            case "alg":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'alg' must be a string."));
               }

               hasAlg = true;
               alg = reader.GetString();
               break;

            case "pub":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'pub' must be a string."));
               }

               pub = reader.GetString();
               break;

            case "crv":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'crv' must be a string."));
               }

               crv = reader.GetString();
               break;

            case "x":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'x' must be a string."));
               }

               x = reader.GetString();
               break;

            case "y":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'y' must be a string."));
               }

               y = reader.GetString();
               break;

            case "n":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'n' must be a string."));
               }

               n = reader.GetString();
               break;

            case "e":
               if (reader.TokenType != JsonTokenType.String)
               {
                  return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'e' must be a string."));
               }

               e = reader.GetString();
               break;

            default:
               reader.Skip();
               break;
         }
      }

      if (hasUse)
      {
         if (string.IsNullOrEmpty(use))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'use' must not be empty."));
         }

         if (!string.Equals(use, "sig", StringComparison.Ordinal))
         {
            return new((AsymmetricKeyEntry?)null);
         }
      }

      if (hasAlg && string.IsNullOrWhiteSpace(alg))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK 'alg' must not be empty."));
      }

      if (hasKeyOps && !hasVerifyOp)
      {
         return new((AsymmetricKeyEntry?)null);
      }

      if (alg is not null && IsJweKeyManagementAlgorithm(alg))
      {
         return new((AsymmetricKeyEntry?)null);
      }

      if (string.IsNullOrWhiteSpace(kty))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK signing entry must include valid 'kty'."));
      }

      if (kty is not ("AKP" or "OKP" or "EC" or "RSA"))
      {
         return new((AsymmetricKeyEntry?)null);
      }

      if (string.IsNullOrWhiteSpace(kid) || !IsValidKeyIdSpan(kid.AsSpan()))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK signing entry must include valid 'kid' and 'kty'."));
      }

      if (string.Equals(kty, "AKP", StringComparison.Ordinal))
      {
         var (keyAlg, mldsaAlg) = alg switch
         {
            "ML-DSA-44" => (AsymmetricKeyAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa44),
            "ML-DSA-65" => (AsymmetricKeyAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa65),
            "ML-DSA-87" => (AsymmetricKeyAlgorithm.MLDsa87, MLDsaAlgorithm.MLDsa87),
            _ => (default(AsymmetricKeyAlgorithm), (MLDsaAlgorithm?)null)
         };

         if (mldsaAlg is null || !MLDsa.IsSupported)
         {
            return new((AsymmetricKeyEntry?)null);
         }

         var expectedPubLen = mldsaAlg.PublicKeySizeInBytes;

         if (string.IsNullOrEmpty(pub)
            || !StrictBase64Url.TryGetExactDecodedLength(pub.Length, out var pubLen)
            || pubLen != expectedPubLen)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWK AKP '{alg}' 'pub' parameter is missing or has invalid length."));
         }

         var pubBytes = new byte[expectedPubLen];

         if (!StrictBase64Url.TryDecodeFromChars(pub.AsSpan(), pubBytes, out var pubWritten) || pubWritten != expectedPubLen)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWK AKP '{alg}' 'pub' parameter is not valid canonical Base64Url."));
         }

         MLDsa? imported = null;
         var transferred = false;

         try
         {
            imported = MLDsa.ImportMLDsaPublicKey(mldsaAlg, pubBytes);
            var entry = new AsymmetricKeyEntry(
               kid,
               keyAlg,
               isActive: false,
               hasPrivateKey: false,
               now,
               expiresAt,
               pubBytes,
               ecdsa: null,
               rsa: null,
               ed25519Seed: null,
               compressedP384PublicKey: null,
               imported);
            transferred = true;
            return new(entry);
         }
         catch (Exception ex) when (ex is CryptographicException or ArgumentException)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWK AKP '{alg}' public key material is invalid."));
         }
         finally
         {
            if (!transferred)
            {
               imported?.Dispose();
            }
         }
      }

      if (string.Equals(kty, "OKP", StringComparison.Ordinal))
      {
         if (!string.Equals(crv, "Ed25519", StringComparison.Ordinal))
         {
            return new((AsymmetricKeyEntry?)null);
         }

         if (alg is not null && !string.Equals(alg, "EdDSA", StringComparison.Ordinal))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWK OKP Ed25519 'alg' value '{alg}' is not compatible with EdDSA."));
         }

         if (string.IsNullOrEmpty(x))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK Ed25519 'x' coordinate is missing."));
         }

         var pubBytes = new byte[32];

         if (!StrictBase64Url.TryGetExactDecodedLength(x.Length, out var xLen)
            || xLen != 32
            || !StrictBase64Url.TryDecodeFromChars(x.AsSpan(), pubBytes, out var written)
            || written != 32)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK Ed25519 'x' coordinate is invalid."));
         }

         if (!EdwardsPoint25519.TryDecode(pubBytes, out var decodedPoint)
            || Ed25519Provider.IsSmallOrderPoint(decodedPoint))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK Ed25519 public key is non-canonical or small-order."));
         }

         return new(new AsymmetricKeyEntry(
            kid,
            AsymmetricKeyAlgorithm.Ed25519,
            isActive: false,
            hasPrivateKey: false,
            now,
            expiresAt,
            pubBytes,
            ecdsa: null,
            rsa: null,
            ed25519Seed: null,
            compressedP384PublicKey: null,
            pinnedJwtAlgorithm: alg is not null ? JwtAlgorithm.EdDSA : null));
      }

      if (string.Equals(kty, "EC", StringComparison.Ordinal))
      {
         var (ecAlg, curve, coordLen, expectedEcJwtAlg, expectedEcAlgName) = crv switch
         {
            "P-256" => (AsymmetricKeyAlgorithm.EcdsaP256, ECCurve.NamedCurves.nistP256, 32, JwtAlgorithm.ES256, "ES256"),
            "P-384" => (AsymmetricKeyAlgorithm.EcdsaP384, ECCurve.NamedCurves.nistP384, 48, JwtAlgorithm.ES384, "ES384"),
            "P-521" => (AsymmetricKeyAlgorithm.EcdsaP521, ECCurve.NamedCurves.nistP521, 66, JwtAlgorithm.ES512, "ES512"),
            _ => (default(AsymmetricKeyAlgorithm), default(ECCurve), 0, default(JwtAlgorithm), string.Empty)
         };

         if (coordLen == 0)
         {
            return new((AsymmetricKeyEntry?)null);
         }

         if (alg is not null && !string.Equals(alg, expectedEcAlgName, StringComparison.Ordinal))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWK EC '{crv}' 'alg' value '{alg}' does not match '{expectedEcAlgName}'."));
         }

         if (string.IsNullOrEmpty(x) || string.IsNullOrEmpty(y)
            || !StrictBase64Url.TryGetExactDecodedLength(x.Length, out var xLen) || xLen != coordLen
            || !StrictBase64Url.TryGetExactDecodedLength(y.Length, out var yLen) || yLen != coordLen)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK EC coordinates are missing or have invalid length."));
         }

         var xBytes = new byte[coordLen];
         var yBytes = new byte[coordLen];

         if (!StrictBase64Url.TryDecodeFromChars(x.AsSpan(), xBytes, out var xWritten) || xWritten != coordLen
            || !StrictBase64Url.TryDecodeFromChars(y.AsSpan(), yBytes, out var yWritten) || yWritten != coordLen)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK EC coordinates are not valid canonical Base64Url."));
         }

         var ecdsa = ECDsa.Create();
         var transferred = false;

         try
         {
            ecdsa.ImportParameters(new ECParameters
            {
               Curve = curve,
               Q = new ECPoint { X = xBytes, Y = yBytes }
            });

            var spki = ecdsa.ExportSubjectPublicKeyInfo();
            byte[]? compressedP384 = ecAlg == AsymmetricKeyAlgorithm.EcdsaP384
               ? ExportCompressedP384PublicKey(ecdsa)
               : null;

            var entry = new AsymmetricKeyEntry(
               kid,
               ecAlg,
               isActive: false,
               hasPrivateKey: false,
               now,
               expiresAt,
               spki,
               ecdsa,
               rsa: null,
               ed25519Seed: null,
               compressedP384,
               pinnedJwtAlgorithm: alg is not null ? expectedEcJwtAlg : null);
            transferred = true;
            return new(entry);
         }
         catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK EC public key point is invalid."));
         }
         finally
         {
            if (!transferred)
            {
               ecdsa.Dispose();
            }
         }
      }

      if (string.Equals(kty, "RSA", StringComparison.Ordinal))
      {
         JwtAlgorithm? pinnedRsaAlg = null;

         if (alg is not null)
         {
            if (!TryMapRsaJwkAlgorithm(alg, out var parsedRsaAlg))
            {
               return new(TokenError.Create(TokenErrorCode.InvalidPayload, $"JWK RSA 'alg' value '{alg}' is not a supported RSA signature algorithm."));
            }

            pinnedRsaAlg = parsedRsaAlg;
         }

         if (string.IsNullOrEmpty(n) || string.IsNullOrEmpty(e)
            || !StrictBase64Url.TryGetExactDecodedLength(n.Length, out var nLen) || nLen is < 256 or > 1024
            || !StrictBase64Url.TryGetExactDecodedLength(e.Length, out var eLen) || eLen is < 1 or > 8)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK RSA modulus or exponent is missing or below 2048-bit minimum."));
         }

         var nBytes = new byte[nLen];
         var eBytes = new byte[eLen];

         if (!StrictBase64Url.TryDecodeFromChars(n.AsSpan(), nBytes, out var nWritten) || nWritten != nLen
            || !StrictBase64Url.TryDecodeFromChars(e.AsSpan(), eBytes, out var eWritten) || eWritten != eLen)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK RSA parameters are not valid canonical Base64Url."));
         }

         if (nBytes[0] == 0
            || (nLen == 256 && nBytes[0] < 0x80)
            || (nBytes[^1] & 1) == 0
            || eBytes[0] == 0
            || !IsValidRsaPublicExponent(eBytes))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK RSA modulus or exponent violates RFC 7518 canonical Base64urlUInt or minimum strength rules."));
         }

         var rsa = RSA.Create();
         var transferred = false;

         try
         {
            rsa.ImportParameters(new RSAParameters { Modulus = nBytes, Exponent = eBytes });

            if (rsa.KeySize < 2048)
            {
               return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK RSA modulus is below 2048-bit minimum."));
            }

            var rsaAlg = rsa.KeySize switch
            {
               >= 4096 => AsymmetricKeyAlgorithm.Rsa4096,
               >= 3072 => AsymmetricKeyAlgorithm.Rsa3072,
               _ => AsymmetricKeyAlgorithm.Rsa2048
            };

            var spki = rsa.ExportSubjectPublicKeyInfo();
            var entry = new AsymmetricKeyEntry(
               kid,
               rsaAlg,
               isActive: false,
               hasPrivateKey: false,
               now,
               expiresAt,
               spki,
               ecdsa: null,
               rsa,
               ed25519Seed: null,
               compressedP384PublicKey: null,
               pinnedJwtAlgorithm: pinnedRsaAlg);
            transferred = true;
            return new(entry);
         }
         catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
         {
            return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWK RSA public key parameters are invalid."));
         }
         finally
         {
            if (!transferred)
            {
               rsa.Dispose();
            }
         }
      }

      return new((AsymmetricKeyEntry?)null);
   }

   private static bool IsJweKeyManagementAlgorithm(string alg)
      => alg.StartsWith("RSA-OAEP", StringComparison.Ordinal)
         || string.Equals(alg, "RSA1_5", StringComparison.Ordinal)
         || alg.StartsWith("ECDH-ES", StringComparison.Ordinal)
         || alg.StartsWith("PBES2-", StringComparison.Ordinal)
         || string.Equals(alg, "dir", StringComparison.Ordinal)
         || ((alg.StartsWith("A128", StringComparison.Ordinal)
            || alg.StartsWith("A192", StringComparison.Ordinal)
            || alg.StartsWith("A256", StringComparison.Ordinal))
            && (alg.EndsWith("KW", StringComparison.Ordinal) || alg.EndsWith("GCMKW", StringComparison.Ordinal)));

   private static bool TryMapRsaJwkAlgorithm(string alg, out JwtAlgorithm jwtAlgorithm)
   {
      switch (alg)
      {
         case "RS256":
            jwtAlgorithm = JwtAlgorithm.RS256;
            return true;

         case "RS384":
            jwtAlgorithm = JwtAlgorithm.RS384;
            return true;

         case "RS512":
            jwtAlgorithm = JwtAlgorithm.RS512;
            return true;

         case "PS256":
            jwtAlgorithm = JwtAlgorithm.PS256;
            return true;

         case "PS384":
            jwtAlgorithm = JwtAlgorithm.PS384;
            return true;

         case "PS512":
            jwtAlgorithm = JwtAlgorithm.PS512;
            return true;

         default:
            jwtAlgorithm = default;
            return false;
      }
   }

   private static bool IsValidRsaPublicExponent(ReadOnlySpan<byte> exponentBigEndian)
   {
      if (exponentBigEndian.IsEmpty || (exponentBigEndian[^1] & 1) == 0)
      {
         return false;
      }

      return exponentBigEndian.Length > 1 || exponentBigEndian[0] >= 3;
   }

   private static bool IsRsaPss(JwtAlgorithm algorithm)
      => algorithm is JwtAlgorithm.PS256 or JwtAlgorithm.PS384 or JwtAlgorithm.PS512;

   private static HashAlgorithmName GetHashAlgorithm(JwtAlgorithm algorithm)
      => algorithm switch
      {
         JwtAlgorithm.ES256 or JwtAlgorithm.RS256 or JwtAlgorithm.PS256 => HashAlgorithmName.SHA256,
         JwtAlgorithm.ES384 or JwtAlgorithm.RS384 or JwtAlgorithm.PS384 => HashAlgorithmName.SHA384,
         JwtAlgorithm.ES512 or JwtAlgorithm.RS512 or JwtAlgorithm.PS512 => HashAlgorithmName.SHA512,
         _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
      };

   private sealed class AsymmetricKeyEntry(
      string keyId,
      AsymmetricKeyAlgorithm algorithm,
      bool isActive,
      bool hasPrivateKey,
      DateTimeOffset createdAtUtc,
      DateTimeOffset? expiresAtUtc,
      byte[] publicKeyBytes,
      ECDsa? ecdsa,
      RSA? rsa,
      byte[]? ed25519Seed,
      byte[]? compressedP384PublicKey,
      MLDsa? mldsa = null,
      JwtAlgorithm? pinnedJwtAlgorithm = null) : IDisposable
   {
      public string KeyId { get; } = keyId;

      public AsymmetricKeyAlgorithm Algorithm { get; } = algorithm;

      public JwtAlgorithm? PinnedJwtAlgorithm { get; } = pinnedJwtAlgorithm;

      public Lock CryptoGate { get; } = new();

      public bool IsActive { get; set; } = isActive;

      public bool HasPrivateKey { get; } = hasPrivateKey;

      public bool IsRevoked { get; private set; }

      public DateTimeOffset CreatedAtUtc { get; } = createdAtUtc;

      public DateTimeOffset? ExpiresAtUtc { get; } = expiresAtUtc;

      public byte[] PublicKeyBytes { get; } = publicKeyBytes;

      public ECDsa? Ecdsa { get; private set; } = ecdsa;

      public RSA? Rsa { get; private set; } = rsa;

      public byte[]? Ed25519Seed { get; private set; } = ed25519Seed;

      public byte[]? CompressedP384PublicKey { get; } = compressedP384PublicKey;

      public MLDsa? MLDsa { get; private set; } = mldsa;

      public AsymmetricPublicKeyInfo ToPublicInfo()
         => new(KeyId, Algorithm, IsActive, IsRevoked, CreatedAtUtc, ExpiresAtUtc, [.. PublicKeyBytes]);

      public void RevokeAndDispose()
      {
         IsActive = false;
         IsRevoked = true;
         Dispose();
      }

      public void Dispose()
      {
         try
         {
            try
            {
               Ecdsa?.Dispose();
               Ecdsa = null;
            }
            finally
            {
               try
               {
                  Rsa?.Dispose();
                  Rsa = null;
               }
               finally
               {
                  MLDsa?.Dispose();
                  MLDsa = null;
               }
            }
         }
         finally
         {
            if (Ed25519Seed is not null)
            {
               CryptographicOperations.ZeroMemory(Ed25519Seed);
               Ed25519Seed = null;
            }
         }
      }
   }
}
