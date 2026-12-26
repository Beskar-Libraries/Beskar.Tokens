using System.Buffers.Binary;
using System.Security.Cryptography;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;
using Beskar.Secrets.Keys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Secrets;

/// <summary>
/// <see cref="IAsymmetricTokenKeyProvider"/> backed by <see cref="AsymmetricSigningKeyRing"/> from <c>Beskar.Secrets</c>.
/// Supports zero-downtime key rotation for JWT <c>ES256</c>/<c>ES384</c>, PASETO <c>v3.public</c>, and JWKS public key export
/// while keeping private ECDSA key handles strictly sealed inside <see cref="AsymmetricSigningKeyRing"/>.
/// </summary>
public sealed class SecretsAsymmetricTokenKeyProvider : IAsymmetricTokenKeyProvider
{
   private const uint BskgMagic = 0x42534B47;
   private const byte BskgVersion = 1;
   private const int BskgHeaderLength = 10;

   private static ReadOnlySpan<byte> PasetoV3PublicHeader => "v3.public."u8;

   private readonly AsymmetricSigningKeyRing _signingKeyRing;
   private readonly string _keyName;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="SecretsAsymmetricTokenKeyProvider"/>.</summary>
   public SecretsAsymmetricTokenKeyProvider(
      AsymmetricSigningKeyRing signingKeyRing,
      string keyName,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(signingKeyRing);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

      if (keyName.Length > SecretsSymmetricTokenKeyProvider.MaxKeyNameLength
         || keyName.IndexOf(':') >= 0
         || keyName.IndexOf('.') >= 0
         || SecretsSymmetricTokenKeyProvider.ContainsWhitespaceOrControlChars(keyName.AsSpan()))
      {
         throw new ArgumentException($"KeyName must be at most {SecretsSymmetricTokenKeyProvider.MaxKeyNameLength} characters and cannot contain ':', '.', whitespace, or control characters.", nameof(keyName));
      }

      _signingKeyRing = signingKeyRing;
      _keyName = keyName;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <summary>Gets the logical signing key family name in <see cref="AsymmetricSigningKeyRing"/>.</summary>
   public string KeyName => _keyName;

   /// <inheritdoc />
   public Result<string, TokenError> TrySignJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<byte> data,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      signatureLength = 0;

      if (algorithm is not (JwtAlgorithm.ES256 or JwtAlgorithm.ES384))
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, $"Beskar.Secrets AsymmetricSigningKeyRing supports ES256 and ES384, not '{algorithm.ToFastString()}'."));
      }

      var expectedAlg = algorithm == JwtAlgorithm.ES256
         ? SigningAlgorithm.EcdsaP256Sha256
         : SigningAlgorithm.EcdsaP384Sha384;

      try
      {
         var now = _timeProvider.GetUtcNow();
         var activeInfo = FindActivePublicKey();

         if (activeInfo is null)
         {
            return new(string.IsNullOrEmpty(requestedKeyId)
               ? TokenError.Create(TokenErrorCode.KeyNotFound, $"No active signing key found for '{_keyName}'.")
               : TokenError.KeyNotFound(requestedKeyId));
         }

         var activeKeyId = SecretsSymmetricTokenKeyProvider.FormatKeyId(_keyName, activeInfo.Value.Version);

         if (!string.IsNullOrEmpty(requestedKeyId) && !string.Equals(requestedKeyId, activeKeyId, StringComparison.Ordinal))
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"Requested key '{requestedKeyId}' is not the active primary key ('{activeKeyId}')."));
         }

         if (activeInfo.Value.ExpiresAt is { } activeExpiresAt && now >= activeExpiresAt)
         {
            return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Active key '{activeKeyId}' has expired."));
         }

         if (activeInfo.Value.Algorithm != expectedAlg)
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Active key '{activeKeyId}' algorithm does not match '{algorithm.ToFastString()}'."));
         }

         var signRes = _signingKeyRing.SignData(_keyName, data);

         if (signRes.Failed)
         {
            return new(SecretsSymmetricTokenKeyProvider.MapSecretError(signRes.Error));
         }

         var bskgSig = signRes.Success;

         if (bskgSig.Length <= BskgHeaderLength)
         {
            return new(TokenError.InvalidSignature("Unexpected BSKG signature length."));
         }

         var actualAlg = (SigningAlgorithm)bskgSig[5];
         var version = BinaryPrimitives.ReadUInt32BigEndian(bskgSig.AsSpan(6, 4));
         var keyId = SecretsSymmetricTokenKeyProvider.FormatKeyId(_keyName, version);

         if (!string.IsNullOrEmpty(requestedKeyId) && !string.Equals(requestedKeyId, keyId, StringComparison.Ordinal))
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"Requested key '{requestedKeyId}' is not the active primary key ('{keyId}')."));
         }

         if (actualAlg != expectedAlg)
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, $"Active key '{keyId}' algorithm does not match '{algorithm.ToFastString()}'."));
         }

         var rawSig = bskgSig.AsSpan(BskgHeaderLength);

         if (signatureDestination.Length < rawSig.Length)
         {
            return new(TokenError.InvalidArgument("Signature destination buffer is too small."));
         }

         rawSig.CopyTo(signatureDestination);
         signatureLength = rawSig.Length;
         return new(keyId);
      }
      catch (ObjectDisposedException)
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Underlying asymmetric signing key ring has been disposed."));
      }
   }

   /// <inheritdoc />
   public Result<string, TokenError> TryVerifyJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> data,
      ReadOnlySpan<byte> signature)
   {
      if (algorithm is not (JwtAlgorithm.ES256 or JwtAlgorithm.ES384))
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, $"Unsupported algorithm '{algorithm.ToFastString()}'."));
      }

      var signingAlg = algorithm == JwtAlgorithm.ES256
         ? SigningAlgorithm.EcdsaP256Sha256
         : SigningAlgorithm.EcdsaP384Sha384;

      var expectedSigLen = signingAlg == SigningAlgorithm.EcdsaP256Sha256 ? 64 : 96;

      if (signature.Length != expectedSigLen)
      {
         return new(TokenError.InvalidSignature("JWT ECDSA signature length is invalid."));
      }

      try
      {
         var now = _timeProvider.GetUtcNow();
         var pubKeys = _signingKeyRing.ExportPublicKeys(_keyName);

         if (!keyId.IsEmpty)
         {
            if (!SecretsSymmetricTokenKeyProvider.TryParseKeyId(keyId, out var parsedName, out var version)
               || !parsedName.Equals(_keyName.AsSpan(), StringComparison.Ordinal))
            {
               return new(TokenError.KeyNotFound(new string(keyId)));
            }

            for (var attempt = 0; attempt < 2; attempt++)
            {
               var keysToScan = attempt == 0 ? pubKeys : _signingKeyRing.ExportPublicKeys(_keyName);

               for (var i = 0; i < keysToScan.Count; i++)
               {
                  var info = keysToScan[i];

                  if (info.Version == version)
                  {
                     if (info.State == KeyVersionState.Revoked)
                     {
                        return new(TokenError.KeyRevoked(new string(keyId)));
                     }

                     if (info.ExpiresAt is { } expiresAt && now >= expiresAt)
                     {
                        return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{new string(keyId)}' has expired."));
                     }

                     return VerifyVersionedSignature(signingAlg, version, data, signature);
                  }
               }
            }

            var probe = VerifyVersionedSignature(signingAlg, version, ReadOnlySpan<byte>.Empty, signature);
            return probe.Failed ? probe : new(TokenError.InvalidSignature());
         }

         for (var i = pubKeys.Count - 1; i >= 0; i--)
         {
            var info = pubKeys[i];

            if (info.Algorithm != signingAlg
               || info.State == KeyVersionState.Revoked
               || (info.ExpiresAt is { } expiresAt && now >= expiresAt))
            {
               continue;
            }

            var res = VerifyVersionedSignature(signingAlg, info.Version, data, signature);

            if (!res.Failed)
            {
               return res;
            }
         }

         return new(TokenError.InvalidSignature());
      }
      catch (ObjectDisposedException)
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Underlying asymmetric signing key ring has been disposed."));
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

      try
      {
         for (var attempt = 0; attempt < 4; attempt++)
         {
            var activeInfo = FindActivePublicKey();

            if (activeInfo is null)
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"No active P-384 signing key found for '{_keyName}'."));
            }

            var info = activeInfo.Value;
            var expectedKeyId = SecretsSymmetricTokenKeyProvider.FormatKeyId(_keyName, info.Version);

            if (!string.IsNullOrEmpty(requestedKeyId) && !string.Equals(requestedKeyId, expectedKeyId, StringComparison.Ordinal))
            {
               return new(TokenError.KeyNotFound(requestedKeyId));
            }

            if (info.ExpiresAt is { } expiresAt && _timeProvider.GetUtcNow() >= expiresAt)
            {
               return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Active key '{expectedKeyId}' has expired."));
            }

            if (info.Algorithm != SigningAlgorithm.EcdsaP384Sha384)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "PASETO v3.public requires an EcdsaP384Sha384 key."));
            }

            var compressedPk = ExportCompressedP384FromSpki(info.SubjectPublicKeyInfo);
            var paeLen = ComputePae5Length(compressedPk, PasetoV3PublicHeader, message, footer, implicitAssertion);
            using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

            Result<byte[], SecretError> signRes;

            try
            {
               EncodePae5(paeOwner.Span, compressedPk, PasetoV3PublicHeader, message, footer, implicitAssertion);
               signRes = _signingKeyRing.SignData(_keyName, paeOwner.Span);
            }
            finally
            {
               CryptographicOperations.ZeroMemory(paeOwner.Span);
            }

            if (signRes.Failed)
            {
               return new(SecretsSymmetricTokenKeyProvider.MapSecretError(signRes.Error));
            }

            var bskgSig = signRes.Success;

            if (bskgSig.Length != BskgHeaderLength + 96)
            {
               return new(TokenError.InvalidSignature("Unexpected P-384 signature length."));
            }

            var signedVersion = BinaryPrimitives.ReadUInt32BigEndian(bskgSig.AsSpan(6, 4));

            if (signedVersion != info.Version)
            {
               if (attempt < 3 && string.IsNullOrEmpty(requestedKeyId))
               {
                  continue;
               }

               return new(TokenError.Create(TokenErrorCode.KeyNotFound, "Signing key rotated concurrently during PASETO v3.public signing; retry."));
            }

            bskgSig.AsSpan(BskgHeaderLength, 96).CopyTo(signatureDestination);
            signatureLength = 96;
            return new(expectedKeyId);
         }

         return new(TokenError.Create(TokenErrorCode.KeyNotFound, "Signing key rotated concurrently during PASETO v3.public signing; retry."));
      }
      catch (ObjectDisposedException)
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Underlying asymmetric signing key ring has been disposed."));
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

      try
      {
         var now = _timeProvider.GetUtcNow();
         var pubKeys = _signingKeyRing.ExportPublicKeys(_keyName);

         if (!keyId.IsEmpty)
         {
            if (!SecretsSymmetricTokenKeyProvider.TryParseKeyId(keyId, out var parsedName, out var version)
               || !parsedName.Equals(_keyName.AsSpan(), StringComparison.Ordinal))
            {
               return new(TokenError.KeyNotFound(new string(keyId)));
            }

            for (var attempt = 0; attempt < 2; attempt++)
            {
               var keysToScan = attempt == 0 ? pubKeys : _signingKeyRing.ExportPublicKeys(_keyName);

               for (var i = 0; i < keysToScan.Count; i++)
               {
                  var info = keysToScan[i];

                  if (info.Version == version)
                  {
                     if (info.State == KeyVersionState.Revoked)
                     {
                        return new(TokenError.KeyRevoked(new string(keyId)));
                     }

                     if (info.ExpiresAt is { } expiresAt && now >= expiresAt)
                     {
                        return new(TokenError.Create(TokenErrorCode.KeyExpired, $"Key '{new string(keyId)}' has expired."));
                     }

                     return VerifyPasetoV3WithPublicInfo(info, message, footer, implicitAssertion, signature);
                  }
               }
            }

            var probe = VerifyVersionedSignature(SigningAlgorithm.EcdsaP384Sha384, version, ReadOnlySpan<byte>.Empty, signature);
            return probe.Failed ? probe : new(TokenError.InvalidSignature());
         }

         for (var i = pubKeys.Count - 1; i >= 0; i--)
         {
            var info = pubKeys[i];

            if (info.Algorithm != SigningAlgorithm.EcdsaP384Sha384
               || info.State == KeyVersionState.Revoked
               || (info.ExpiresAt is { } expiresAt && now >= expiresAt))
            {
               continue;
            }

            var res = VerifyPasetoV3WithPublicInfo(info, message, footer, implicitAssertion, signature);

            if (!res.Failed)
            {
               return res;
            }
         }

         return new(TokenError.InvalidSignature());
      }
      catch (ObjectDisposedException)
      {
         return new(TokenError.Create(TokenErrorCode.Disposed, "Underlying asymmetric signing key ring has been disposed."));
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
      return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "Beskar.Secrets AsymmetricSigningKeyRing uses NIST P-256/P-384 and does not support Ed25519 (v4.public)."));
   }

   /// <inheritdoc />
   public Result<string, TokenError> TryVerifyPasetoV4Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> preAuthData,
      ReadOnlySpan<byte> signature)
      => new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "Beskar.Secrets AsymmetricSigningKeyRing uses NIST P-256/P-384 and does not support Ed25519 (v4.public)."));

   /// <inheritdoc />
   public IReadOnlyList<AsymmetricPublicKeyInfo> GetPublicKeys()
   {
      IReadOnlyList<SigningPublicKeyInfo> exported;

      try
      {
         exported = _signingKeyRing.ExportPublicKeys(_keyName);
      }
      catch (ObjectDisposedException)
      {
         return [];
      }

      if (exported.Count == 0)
      {
         return [];
      }

      var list = new List<AsymmetricPublicKeyInfo>(exported.Count);

      for (var i = 0; i < exported.Count; i++)
      {
         var info = exported[i];
         AsymmetricKeyAlgorithm alg;

         switch (info.Algorithm)
         {
            case SigningAlgorithm.EcdsaP256Sha256:
               alg = AsymmetricKeyAlgorithm.EcdsaP256;
               break;

            case SigningAlgorithm.EcdsaP384Sha384:
               alg = AsymmetricKeyAlgorithm.EcdsaP384;
               break;

            default:
               continue;
         }

         list.Add(new AsymmetricPublicKeyInfo(
            SecretsSymmetricTokenKeyProvider.FormatKeyId(info.KeyName, info.Version),
            alg,
            IsActive: info.State == KeyVersionState.Active,
            IsRevoked: info.State == KeyVersionState.Revoked,
            info.CreatedAt,
            info.ExpiresAt,
            [.. info.SubjectPublicKeyInfo]));
      }

      return list;
   }

   private Result<string, TokenError> VerifyPasetoV3WithPublicInfo(
      SigningPublicKeyInfo info,
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      ReadOnlySpan<byte> signature)
   {
      if (info.Algorithm != SigningAlgorithm.EcdsaP384Sha384)
      {
         return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "Key is not EcdsaP384Sha384."));
      }

      var compressedPk = ExportCompressedP384FromSpki(info.SubjectPublicKeyInfo);
      var paeLen = ComputePae5Length(compressedPk, PasetoV3PublicHeader, message, footer, implicitAssertion);
      using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

      try
      {
         EncodePae5(paeOwner.Span, compressedPk, PasetoV3PublicHeader, message, footer, implicitAssertion);
         return VerifyVersionedSignature(SigningAlgorithm.EcdsaP384Sha384, info.Version, paeOwner.Span, signature);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(paeOwner.Span);
      }
   }

   private Result<string, TokenError> VerifyVersionedSignature(
      SigningAlgorithm signingAlg,
      uint version,
      ReadOnlySpan<byte> data,
      ReadOnlySpan<byte> rawSignature)
   {
      Span<byte> bskg = stackalloc byte[BskgHeaderLength + rawSignature.Length];
      BinaryPrimitives.WriteUInt32BigEndian(bskg[..4], BskgMagic);
      bskg[4] = BskgVersion;
      bskg[5] = (byte)signingAlg;
      BinaryPrimitives.WriteUInt32BigEndian(bskg[6..10], version);
      rawSignature.CopyTo(bskg[BskgHeaderLength..]);

      var verifyRes = _signingKeyRing.VerifyData(_keyName, data, bskg);

      if (verifyRes.Failed)
      {
         return new(SecretsSymmetricTokenKeyProvider.MapSecretError(verifyRes.Error));
      }

      return new(SecretsSymmetricTokenKeyProvider.FormatKeyId(_keyName, verifyRes.Success));
   }

   private SigningPublicKeyInfo? FindActivePublicKey()
   {
      var exported = _signingKeyRing.ExportPublicKeys(_keyName);

      for (var i = exported.Count - 1; i >= 0; i--)
      {
         if (exported[i].State == KeyVersionState.Active)
         {
            return exported[i];
         }
      }

      return null;
   }

   private static byte[] ExportCompressedP384FromSpki(byte[] spki)
   {
      using var ecdsa = ECDsa.Create();
      ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
      var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
      var x = parameters.Q.X ?? throw new CryptographicException("ECDSA P-384 public key X coordinate is missing.");
      var y = parameters.Q.Y ?? throw new CryptographicException("ECDSA P-384 public key Y coordinate is missing.");

      if (y.Length is 0 or > 48)
      {
         throw new CryptographicException("ECDSA P-384 public key Y coordinate length is invalid.");
      }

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

   private static int ComputePae5Length(
      ReadOnlySpan<byte> p0,
      ReadOnlySpan<byte> p1,
      ReadOnlySpan<byte> p2,
      ReadOnlySpan<byte> p3,
      ReadOnlySpan<byte> p4)
      => checked(8 + (8 + p0.Length) + (8 + p1.Length) + (8 + p2.Length) + (8 + p3.Length) + (8 + p4.Length));

   private static void EncodePae5(
      Span<byte> dest,
      ReadOnlySpan<byte> p0,
      ReadOnlySpan<byte> p1,
      ReadOnlySpan<byte> p2,
      ReadOnlySpan<byte> p3,
      ReadOnlySpan<byte> p4)
   {
      var offset = 0;
      WriteLe64(dest, ref offset, 5UL);
      WritePiece(dest, ref offset, p0);
      WritePiece(dest, ref offset, p1);
      WritePiece(dest, ref offset, p2);
      WritePiece(dest, ref offset, p3);
      WritePiece(dest, ref offset, p4);
   }

   private static void WritePiece(Span<byte> dest, ref int offset, ReadOnlySpan<byte> piece)
   {
      WriteLe64(dest, ref offset, (ulong)piece.Length);
      piece.CopyTo(dest[offset..]);
      offset += piece.Length;
   }

   private static void WriteLe64(Span<byte> dest, ref int offset, ulong value)
   {
      BinaryPrimitives.WriteUInt64LittleEndian(dest[offset..(offset + 8)], value & 0x7FFF_FFFF_FFFF_FFFFUL);
      offset += 8;
   }
}
