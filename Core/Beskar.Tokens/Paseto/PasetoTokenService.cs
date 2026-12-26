using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Diagnostics;

namespace Beskar.Tokens.Paseto;

/// <summary>
/// Reflection-free, Span-based PASETO v3 and v4 token engine implementing the official PASETO specifications:
/// <c>v3.local</c> (HKDF-SHA384 + AES-256-CTR + HMAC-SHA384), <c>v3.public</c> (ECDSA P-384 + compressed-key PAE),
/// <c>v4.local</c> (XChaCha20 + BLAKE2b-256), and <c>v4.public</c> (RFC 8032 Ed25519),
/// with structured footers, implicit assertions, duplicate-key rejection, key rotation, and revocation.
/// </summary>
public sealed class PasetoTokenService : IPasetoTokenService
{
   private static ReadOnlySpan<byte> V3LocalHeader => "v3.local."u8;
   private static ReadOnlySpan<byte> V3PublicHeader => "v3.public."u8;
   private static ReadOnlySpan<byte> V4LocalHeader => "v4.local."u8;
   private static ReadOnlySpan<byte> V4PublicHeader => "v4.public."u8;
   private static ReadOnlySpan<byte> EncryptionDomainSep => "paseto-encryption-key"u8;
   private static ReadOnlySpan<byte> AuthDomainSep => "paseto-auth-key-for-aead"u8;

   private const int NonceLength = 32;
   private const int V3TagLength = 48;
   private const int V4TagLength = 32;
   private const int V3SignatureLength = 96;
   private const int V4SignatureLength = 64;
   private const int MaxSymmetricKeyBytes = 128;

   private readonly ISymmetricTokenKeyProvider? _symmetricKeyProvider;
   private readonly IAsymmetricTokenKeyProvider? _asymmetricKeyProvider;
   private readonly ITokenRevocationProvider? _revocationProvider;
   private readonly ITokenAuditSink _auditSink;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="PasetoTokenService"/>.</summary>
   public PasetoTokenService(
      ISymmetricTokenKeyProvider? symmetricKeyProvider = null,
      IAsymmetricTokenKeyProvider? asymmetricKeyProvider = null,
      ITokenRevocationProvider? revocationProvider = null,
      ITokenAuditSink? auditSink = null,
      TimeProvider? timeProvider = null)
   {
      if (symmetricKeyProvider is null && asymmetricKeyProvider is null)
      {
         throw new ArgumentException("At least one symmetric or asymmetric key provider must be configured.");
      }

      _symmetricKeyProvider = symmetricKeyProvider;
      _asymmetricKeyProvider = asymmetricKeyProvider;
      _revocationProvider = revocationProvider;
      _auditSink = auditSink ?? NullTokenAuditSink.Instance;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public Result<string, TokenError> Issue(PasetoIssueRequest request)
   {
      ArgumentNullException.ThrowIfNull(request);

      if (!request.Version.IsFastDefined() || !request.Purpose.IsFastDefined())
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedVersion, "Unsupported PASETO version or purpose."));
      }

      if (string.IsNullOrWhiteSpace(request.Subject))
      {
         return new(TokenError.InvalidArgument("PASETO Subject (sub) must not be empty."));
      }

      if (request.Lifetime <= TimeSpan.Zero)
      {
         return new(TokenError.InvalidArgument("PASETO Lifetime must be positive."));
      }

      var customClaims = request.CustomClaims ?? [];
      var scopes = request.Scopes ?? [];
      var roles = request.Roles ?? [];
      var authMethods = request.AuthMethods ?? [];

      if (HasReservedOrDuplicateCustomClaims(customClaims))
      {
         return new(TokenError.InvalidArgument("PASETO CustomClaims cannot contain duplicate names or reserved claim names."));
      }

      if (HasInvalidScopeItems(scopes))
      {
         return new(TokenError.InvalidArgument("PASETO Scopes entries must be non-empty and cannot contain whitespace or control characters."));
      }

      if (HasInvalidStringArrayItems(roles) || HasInvalidStringArrayItems(authMethods))
      {
         return new(TokenError.InvalidArgument("PASETO Roles and AuthMethods entries must be non-empty and cannot contain control characters."));
      }

      var now = _timeProvider.GetUtcNow();

      if (request.Lifetime > DateTimeOffset.MaxValue - now)
      {
         return new(TokenError.InvalidArgument("PASETO Lifetime exceeds maximum representable timestamp."));
      }

      var expiresAt = now.Add(request.Lifetime);
      string tokenId;

      if (string.IsNullOrWhiteSpace(request.TokenId))
      {
         tokenId = Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture);
      }
      else
      {
         if (!IsValidTokenId(request.TokenId.AsSpan()))
         {
            return new(TokenError.InvalidArgument("PASETO TokenId cannot contain leading/trailing whitespace, control characters, or exceed 256 characters."));
         }

         tokenId = request.TokenId;
      }

      using var payloadWriter = new ZeroingPooledBufferWriter(512);
      WritePayloadJson(payloadWriter, request, now, expiresAt, tokenId);
      var payloadBytes = payloadWriter.WrittenSpan;
      var implicitAssertion = request.ImplicitAssertion.Span;

      var format = GetTokenFormat(request.Version, request.Purpose);

      if (request.Purpose == PasetoPurpose.Local)
      {
         if (_symmetricKeyProvider is null)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No symmetric key provider is configured for PASETO local tokens."));
         }

         Span<byte> keyBuf = stackalloc byte[MaxSymmetricKeyBytes];
         Span<byte> nonce = stackalloc byte[NonceLength];

         try
         {
            string resolvedKeyId;
            int keyLen;

            if (!string.IsNullOrWhiteSpace(request.KeyId))
            {
               var exp = _symmetricKeyProvider.TryExportKey(request.KeyId.AsSpan(), keyBuf, out keyLen);

               if (exp.Failed)
               {
                  return new(exp.Error);
               }

               resolvedKeyId = request.KeyId;
            }
            else
            {
               var exp = _symmetricKeyProvider.TryExportActiveKey(keyBuf, out resolvedKeyId, out keyLen);

               if (exp.Failed)
               {
                  return new(exp.Error);
               }
            }

            if (keyLen != 32)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "PASETO local tokens require an exact 32-byte symmetric key."));
            }

            RandomNumberGenerator.Fill(nonce);

            using var footerWriter = new ZeroingPooledBufferWriter(64);

            if (request.EmbedKeyIdInFooter && !string.IsNullOrEmpty(resolvedKeyId))
            {
               WriteFooterJson(footerWriter, resolvedKeyId);
            }

            var footerBytes = footerWriter.WrittenSpan;
            var token = request.Version == PasetoVersion.V3
               ? EncryptV3LocalRaw(keyBuf[..32], nonce, payloadBytes, footerBytes, implicitAssertion)
               : EncryptV4LocalRaw(keyBuf[..32], nonce, payloadBytes, footerBytes, implicitAssertion);

            EmitAudit(now, TokenAuditAction.PasetoIssued, format, request.Subject, request.TenantId, tokenId, resolvedKeyId, succeeded: true);
            return new(token);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(keyBuf);
            CryptographicOperations.ZeroMemory(nonce);
         }
      }

      if (_asymmetricKeyProvider is null)
      {
         return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No asymmetric key provider is configured for PASETO public tokens."));
      }

      var pinKeyId = !string.IsNullOrWhiteSpace(request.KeyId);
      var maxAttempts = pinKeyId ? 1 : 4;
      TokenError lastSignError = default;
      Span<byte> sigBuf = stackalloc byte[V3SignatureLength];

      try
      {
         for (var attempt = 0; attempt < maxAttempts; attempt++)
         {
            var resolveNow = attempt == 0 ? now : _timeProvider.GetUtcNow();
            var resolvedAsymKeyId = ResolveAsymmetricKeyId(request.Version, request.KeyId, resolveNow);

            if (string.IsNullOrEmpty(resolvedAsymKeyId))
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"No active asymmetric signing key found for PASETO {request.Version.ToFastString()}.public."));
            }

            using var pubFooterWriter = new ZeroingPooledBufferWriter(64);

            if (request.EmbedKeyIdInFooter)
            {
               WriteFooterJson(pubFooterWriter, resolvedAsymKeyId);
            }

            var pubFooterBytes = pubFooterWriter.WrittenSpan;

            if (request.Version == PasetoVersion.V3)
            {
               var sig96 = sigBuf[..V3SignatureLength];
               var signRes = _asymmetricKeyProvider.TrySignPasetoV3Public(
                  payloadBytes,
                  pubFooterBytes,
                  implicitAssertion,
                  sig96,
                  out var sigLen,
                  resolvedAsymKeyId);

               if (!signRes.Failed && sigLen == V3SignatureLength)
               {
                  var token = AssemblePasetoToken("v3.public.", payloadBytes, sig96, pubFooterBytes);
                  EmitAudit(resolveNow, TokenAuditAction.PasetoIssued, format, request.Subject, request.TenantId, tokenId, signRes.Success, succeeded: true);
                  return new(token);
               }

               lastSignError = signRes.Failed ? signRes.Error : TokenError.InvalidSignature();

               if (pinKeyId || lastSignError.Code is not (TokenErrorCode.KeyNotFound or TokenErrorCode.KeyRevoked or TokenErrorCode.KeyExpired))
               {
                  return new(lastSignError);
               }

               continue;
            }

            var paeLen = PasetoPae.ComputeLength(V4PublicHeader, payloadBytes, pubFooterBytes, implicitAssertion);
            using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

            try
            {
               PasetoPae.Encode(paeOwner.Span, V4PublicHeader, payloadBytes, pubFooterBytes, implicitAssertion);

               var sig64 = sigBuf[..V4SignatureLength];
               var signV4Res = _asymmetricKeyProvider.TrySignPasetoV4Public(
                  paeOwner.Span,
                  sig64,
                  out var v4SigLen,
                  resolvedAsymKeyId);

               if (!signV4Res.Failed && v4SigLen == V4SignatureLength)
               {
                  var v4Token = AssemblePasetoToken("v4.public.", payloadBytes, sig64, pubFooterBytes);
                  EmitAudit(resolveNow, TokenAuditAction.PasetoIssued, format, request.Subject, request.TenantId, tokenId, signV4Res.Success, succeeded: true);
                  return new(v4Token);
               }

               lastSignError = signV4Res.Failed ? signV4Res.Error : TokenError.InvalidSignature();

               if (pinKeyId || lastSignError.Code is not (TokenErrorCode.KeyNotFound or TokenErrorCode.KeyRevoked or TokenErrorCode.KeyExpired))
               {
                  return new(lastSignError);
               }
            }
            finally
            {
               CryptographicOperations.ZeroMemory(paeOwner.Span);
            }
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(sigBuf);
      }

      return new(lastSignError);
   }

   /// <inheritdoc />
   public Result<PasetoValidationResult, TokenError> Validate(
      ReadOnlySpan<char> token,
      PasetoValidationOptions? options = null)
   {
      var opts = options ?? new PasetoValidationOptions();
      var now = _timeProvider.GetUtcNow();

      if (!TrySplitPaseto(token, opts.MaxTokenLength, out var version, out var purpose, out var bodySegment, out var footerSegment, out var splitError))
      {
         var inferredFormat = InferFormatFromPrefix(token);
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, inferredFormat, null, null, null, null, succeeded: false, splitError.Code, splitError.Message);
         return new(splitError);
      }

      var format = GetTokenFormat(version, purpose);

      if (!IsVersionAllowed(version, opts.AllowedVersions) || !IsPurposeAllowed(purpose, opts.AllowedPurposes))
      {
         var err = TokenError.Create(TokenErrorCode.UnsupportedVersion, "PASETO version or purpose is not permitted by validation policy.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var footerDecodedLen = 0;

      if (!footerSegment.IsEmpty)
      {
         if (!StrictBase64Url.TryGetExactDecodedLength(footerSegment.Length, out footerDecodedLen)
            || footerDecodedLen > opts.MaxFooterBytes)
         {
            var err = TokenError.Create(TokenErrorCode.InvalidFooter, "PASETO footer is malformed or exceeds MaxFooterBytes.");
            EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, null, succeeded: false, err.Code, err.Message);
            return new(err);
         }
      }

      using var footerOwner = footerDecodedLen > 0
         ? SpanOwner<byte>.Allocate(footerDecodedLen)
         : SpanOwner<byte>.Empty;
      ReadOnlySpan<byte> footerBytes = footerDecodedLen > 0 ? footerOwner.Span[..footerDecodedLen] : default;
      string? footerText = null;
      string? footerKeyId = null;

      if (footerDecodedLen > 0)
      {
         if (!StrictBase64Url.TryDecodeFromChars(footerSegment, footerOwner.Span, out var footerWritten) || footerWritten != footerDecodedLen)
         {
            var err = TokenError.Create(TokenErrorCode.InvalidFooter, "PASETO footer is not valid canonical Base64Url.");
            EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, null, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         footerText = Encoding.UTF8.GetString(footerBytes);

         if (!TryExtractFooterKeyId(footerBytes, out footerKeyId))
         {
            var err = TokenError.Create(TokenErrorCode.InvalidFooter, "PASETO JSON footer is malformed or contains duplicate keys.");
            EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, null, succeeded: false, err.Code, err.Message);
            return new(err);
         }
      }

      if (opts.RequireKeyId && string.IsNullOrEmpty(footerKeyId))
      {
         var err = TokenError.Create(TokenErrorCode.InvalidFooter, "PASETO 'kid' footer claim is required.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!StrictBase64Url.TryGetExactDecodedLength(bodySegment.Length, out var bodyDecodedLen) || bodyDecodedLen <= 0)
      {
         var err = TokenError.Malformed("PASETO body is not valid Base64Url.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      using var bodyOwner = SpanOwner<byte>.Allocate(bodyDecodedLen);
      var bodyBytes = bodyOwner.Span;

      try
      {
         if (!StrictBase64Url.TryDecodeFromChars(bodySegment, bodyBytes, out var bodyWritten) || bodyWritten != bodyDecodedLen)
         {
            var err = TokenError.Malformed("PASETO body is not valid canonical Base64Url.");
            EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         var implicitAssertion = opts.ImplicitAssertion.Span;

         if (purpose == PasetoPurpose.Local)
         {
            return ValidateLocal(version, format, bodyBytes, footerBytes, footerText, footerKeyId, implicitAssertion, opts, now);
         }

         return ValidatePublic(version, format, bodyBytes, footerBytes, footerText, footerKeyId, implicitAssertion, opts, now);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(bodyBytes);
      }
   }

   internal static string EncryptV3LocalRaw(
      ReadOnlySpan<byte> key32,
      ReadOnlySpan<byte> nonce32,
      ReadOnlySpan<byte> plaintext,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion)
   {
      Span<byte> encInfo = stackalloc byte[EncryptionDomainSep.Length + NonceLength];
      Span<byte> authInfo = stackalloc byte[AuthDomainSep.Length + NonceLength];
      Span<byte> tmp = stackalloc byte[48];
      Span<byte> ak = stackalloc byte[48];
      Span<byte> tag = stackalloc byte[V3TagLength];

      using var cipherOwner = SpanOwner<byte>.Allocate(plaintext.Length);
      var ciphertext = cipherOwner.Span;

      var paeLen = PasetoPae.ComputeLength(V3LocalHeader, nonce32, ciphertext, footer, implicitAssertion);
      using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

      try
      {
         EncryptionDomainSep.CopyTo(encInfo);
         nonce32.CopyTo(encInfo[EncryptionDomainSep.Length..]);

         AuthDomainSep.CopyTo(authInfo);
         nonce32.CopyTo(authInfo[AuthDomainSep.Length..]);

         HKDF.DeriveKey(HashAlgorithmName.SHA384, key32, tmp, salt: default, info: encInfo);
         HKDF.DeriveKey(HashAlgorithmName.SHA384, key32, ak, salt: default, info: authInfo);

         Aes256Ctr.Transform(tmp[..32], tmp[32..48], plaintext, ciphertext);

         PasetoPae.Encode(paeOwner.Span, V3LocalHeader, nonce32, ciphertext, footer, implicitAssertion);
         HMACSHA384.HashData(ak, paeOwner.Span, tag);

         return AssembleLocalToken("v3.local.", nonce32, ciphertext, tag, footer);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(encInfo);
         CryptographicOperations.ZeroMemory(authInfo);
         CryptographicOperations.ZeroMemory(tmp);
         CryptographicOperations.ZeroMemory(ak);
         CryptographicOperations.ZeroMemory(tag);
         CryptographicOperations.ZeroMemory(ciphertext);
         CryptographicOperations.ZeroMemory(paeOwner.Span);
      }
   }

   internal static bool TryDecryptV3LocalRaw(
      ReadOnlySpan<byte> key32,
      ReadOnlySpan<byte> decodedBody,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      Span<byte> plaintextDestination,
      out int plaintextLength)
   {
      plaintextLength = 0;

      if (decodedBody.Length < NonceLength + V3TagLength)
      {
         return false;
      }

      var cipherLen = decodedBody.Length - NonceLength - V3TagLength;

      if (plaintextDestination.Length < cipherLen)
      {
         return false;
      }

      var nonce = decodedBody[..NonceLength];
      var ciphertext = decodedBody.Slice(NonceLength, cipherLen);
      var providedTag = decodedBody[(NonceLength + cipherLen)..];

      Span<byte> encInfo = stackalloc byte[EncryptionDomainSep.Length + NonceLength];
      Span<byte> authInfo = stackalloc byte[AuthDomainSep.Length + NonceLength];
      Span<byte> tmp = stackalloc byte[48];
      Span<byte> ak = stackalloc byte[48];
      Span<byte> expectedTag = stackalloc byte[V3TagLength];

      var paeLen = PasetoPae.ComputeLength(V3LocalHeader, nonce, ciphertext, footer, implicitAssertion);
      using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

      try
      {
         AuthDomainSep.CopyTo(authInfo);
         nonce.CopyTo(authInfo[AuthDomainSep.Length..]);
         HKDF.DeriveKey(HashAlgorithmName.SHA384, key32, ak, salt: default, info: authInfo);

         PasetoPae.Encode(paeOwner.Span, V3LocalHeader, nonce, ciphertext, footer, implicitAssertion);
         HMACSHA384.HashData(ak, paeOwner.Span, expectedTag);

         if (!CryptographicOperations.FixedTimeEquals(expectedTag, providedTag))
         {
            return false;
         }

         EncryptionDomainSep.CopyTo(encInfo);
         nonce.CopyTo(encInfo[EncryptionDomainSep.Length..]);
         HKDF.DeriveKey(HashAlgorithmName.SHA384, key32, tmp, salt: default, info: encInfo);

         Aes256Ctr.Transform(tmp[..32], tmp[32..48], ciphertext, plaintextDestination[..cipherLen]);
         plaintextLength = cipherLen;
         return true;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(encInfo);
         CryptographicOperations.ZeroMemory(authInfo);
         CryptographicOperations.ZeroMemory(tmp);
         CryptographicOperations.ZeroMemory(ak);
         CryptographicOperations.ZeroMemory(expectedTag);
         CryptographicOperations.ZeroMemory(paeOwner.Span);
      }
   }

   internal static string EncryptV4LocalRaw(
      ReadOnlySpan<byte> key32,
      ReadOnlySpan<byte> nonce32,
      ReadOnlySpan<byte> plaintext,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion)
   {
      Span<byte> encInfo = stackalloc byte[EncryptionDomainSep.Length + NonceLength];
      Span<byte> authInfo = stackalloc byte[AuthDomainSep.Length + NonceLength];
      Span<byte> tmp = stackalloc byte[56];
      Span<byte> ak = stackalloc byte[32];
      Span<byte> tag = stackalloc byte[V4TagLength];

      using var cipherOwner = SpanOwner<byte>.Allocate(plaintext.Length);
      var ciphertext = cipherOwner.Span;

      var paeLen = PasetoPae.ComputeLength(V4LocalHeader, nonce32, ciphertext, footer, implicitAssertion);
      using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

      try
      {
         EncryptionDomainSep.CopyTo(encInfo);
         nonce32.CopyTo(encInfo[EncryptionDomainSep.Length..]);

         AuthDomainSep.CopyTo(authInfo);
         nonce32.CopyTo(authInfo[AuthDomainSep.Length..]);

         Blake2b.ComputeHash(key32, encInfo, tmp);
         Blake2b.ComputeHash(key32, authInfo, ak);

         XChaCha20.Transform(tmp[..32], tmp[32..56], plaintext, ciphertext, initialCounter: 0UL);

         PasetoPae.Encode(paeOwner.Span, V4LocalHeader, nonce32, ciphertext, footer, implicitAssertion);
         Blake2b.ComputeHash(ak, paeOwner.Span, tag);

         return AssembleLocalToken("v4.local.", nonce32, ciphertext, tag, footer);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(encInfo);
         CryptographicOperations.ZeroMemory(authInfo);
         CryptographicOperations.ZeroMemory(tmp);
         CryptographicOperations.ZeroMemory(ak);
         CryptographicOperations.ZeroMemory(tag);
         CryptographicOperations.ZeroMemory(ciphertext);
         CryptographicOperations.ZeroMemory(paeOwner.Span);
      }
   }

   internal static bool TryDecryptV4LocalRaw(
      ReadOnlySpan<byte> key32,
      ReadOnlySpan<byte> decodedBody,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      Span<byte> plaintextDestination,
      out int plaintextLength)
   {
      plaintextLength = 0;

      if (decodedBody.Length < NonceLength + V4TagLength)
      {
         return false;
      }

      var cipherLen = decodedBody.Length - NonceLength - V4TagLength;

      if (plaintextDestination.Length < cipherLen)
      {
         return false;
      }

      var nonce = decodedBody[..NonceLength];
      var ciphertext = decodedBody.Slice(NonceLength, cipherLen);
      var providedTag = decodedBody[(NonceLength + cipherLen)..];

      Span<byte> encInfo = stackalloc byte[EncryptionDomainSep.Length + NonceLength];
      Span<byte> authInfo = stackalloc byte[AuthDomainSep.Length + NonceLength];
      Span<byte> tmp = stackalloc byte[56];
      Span<byte> ak = stackalloc byte[32];
      Span<byte> expectedTag = stackalloc byte[V4TagLength];

      var paeLen = PasetoPae.ComputeLength(V4LocalHeader, nonce, ciphertext, footer, implicitAssertion);
      using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

      try
      {
         AuthDomainSep.CopyTo(authInfo);
         nonce.CopyTo(authInfo[AuthDomainSep.Length..]);
         Blake2b.ComputeHash(key32, authInfo, ak);

         PasetoPae.Encode(paeOwner.Span, V4LocalHeader, nonce, ciphertext, footer, implicitAssertion);
         Blake2b.ComputeHash(ak, paeOwner.Span, expectedTag);

         if (!CryptographicOperations.FixedTimeEquals(expectedTag, providedTag))
         {
            return false;
         }

         EncryptionDomainSep.CopyTo(encInfo);
         nonce.CopyTo(encInfo[EncryptionDomainSep.Length..]);
         Blake2b.ComputeHash(key32, encInfo, tmp);

         XChaCha20.Transform(tmp[..32], tmp[32..56], ciphertext, plaintextDestination[..cipherLen], initialCounter: 0UL);
         plaintextLength = cipherLen;
         return true;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(encInfo);
         CryptographicOperations.ZeroMemory(authInfo);
         CryptographicOperations.ZeroMemory(tmp);
         CryptographicOperations.ZeroMemory(ak);
         CryptographicOperations.ZeroMemory(expectedTag);
         CryptographicOperations.ZeroMemory(paeOwner.Span);
      }
   }

   private Result<PasetoValidationResult, TokenError> ValidateLocal(
      PasetoVersion version,
      TokenFormat format,
      ReadOnlySpan<byte> bodyBytes,
      ReadOnlySpan<byte> footerBytes,
      string? footerText,
      string? footerKeyId,
      ReadOnlySpan<byte> implicitAssertion,
      PasetoValidationOptions opts,
      DateTimeOffset now)
   {
      var minBody = NonceLength + (version == PasetoVersion.V3 ? V3TagLength : V4TagLength);

      if (bodyBytes.Length < minBody)
      {
         var err = TokenError.Malformed("PASETO local body is truncated.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (_symmetricKeyProvider is null)
      {
         var err = TokenError.Create(TokenErrorCode.KeyNotFound, "No symmetric key provider is configured for PASETO local validation.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      Span<byte> keyBuf = stackalloc byte[MaxSymmetricKeyBytes];

      try
      {
         string resolvedKeyId;
         int keyLen;

         if (!string.IsNullOrEmpty(footerKeyId))
         {
            var exp = _symmetricKeyProvider.TryExportKey(footerKeyId.AsSpan(), keyBuf, out keyLen);

            if (exp.Failed)
            {
               EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, exp.Error.Code, exp.Error.Message);
               return new(exp.Error);
            }

            resolvedKeyId = footerKeyId;
         }
         else
         {
            var exp = _symmetricKeyProvider.TryExportActiveKey(keyBuf, out resolvedKeyId, out keyLen);

            if (exp.Failed)
            {
               EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, null, succeeded: false, exp.Error.Code, exp.Error.Message);
               return new(exp.Error);
            }
         }

         if (keyLen != 32)
         {
            var err = TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "PASETO local decryption requires an exact 32-byte key.");
            EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, resolvedKeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         var maxPlainLen = bodyBytes.Length - minBody;
         using var plainOwner = SpanOwner<byte>.Allocate(Math.Max(1, maxPlainLen));
         var plainBuf = plainOwner.Span;

         try
         {
            var decrypted = version == PasetoVersion.V3
               ? TryDecryptV3LocalRaw(keyBuf[..32], bodyBytes, footerBytes, implicitAssertion, plainBuf, out var plainLen)
               : TryDecryptV4LocalRaw(keyBuf[..32], bodyBytes, footerBytes, implicitAssertion, plainBuf, out plainLen);

            if (!decrypted)
            {
               var err = TokenError.InvalidSignature("PASETO local authentication tag verification failed.");
               EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, resolvedKeyId, succeeded: false, err.Code, err.Message);
               return new(err);
            }

            var parsed = ParseAndValidatePayload(plainBuf[..plainLen], version, PasetoPurpose.Local, resolvedKeyId, footerText, opts, now);

            if (parsed.Failed)
            {
               EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, resolvedKeyId, succeeded: false, parsed.Error.Code, parsed.Error.Message);
               return parsed;
            }

            EmitAudit(now, TokenAuditAction.PasetoValidated, format, parsed.Success.Subject, parsed.Success.TenantId, parsed.Success.TokenId, resolvedKeyId, succeeded: true);
            return parsed;
         }
         finally
         {
            CryptographicOperations.ZeroMemory(plainBuf);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(keyBuf);
      }
   }

   private Result<PasetoValidationResult, TokenError> ValidatePublic(
      PasetoVersion version,
      TokenFormat format,
      ReadOnlySpan<byte> bodyBytes,
      ReadOnlySpan<byte> footerBytes,
      string? footerText,
      string? footerKeyId,
      ReadOnlySpan<byte> implicitAssertion,
      PasetoValidationOptions opts,
      DateTimeOffset now)
   {
      if (_asymmetricKeyProvider is null)
      {
         var err = TokenError.Create(TokenErrorCode.KeyNotFound, "No asymmetric key provider is configured for PASETO public validation.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var sigLen = version == PasetoVersion.V3 ? V3SignatureLength : V4SignatureLength;

      if (bodyBytes.Length <= sigLen)
      {
         var err = TokenError.Malformed("PASETO public body is truncated.");
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var messageBytes = bodyBytes[..^sigLen];
      var sigBytes = bodyBytes[^sigLen..];

      Result<string, TokenError> verifyRes;

      if (version == PasetoVersion.V3)
      {
         verifyRes = _asymmetricKeyProvider.TryVerifyPasetoV3Public(
            footerKeyId.AsSpan(),
            messageBytes,
            footerBytes,
            implicitAssertion,
            sigBytes);
      }
      else
      {
         var paeLen = PasetoPae.ComputeLength(V4PublicHeader, messageBytes, footerBytes, implicitAssertion);
         using var paeOwner = SpanOwner<byte>.Allocate(paeLen);

         try
         {
            PasetoPae.Encode(paeOwner.Span, V4PublicHeader, messageBytes, footerBytes, implicitAssertion);

            verifyRes = _asymmetricKeyProvider.TryVerifyPasetoV4Public(
               footerKeyId.AsSpan(),
               paeOwner.Span,
               sigBytes);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(paeOwner.Span);
         }
      }

      if (verifyRes.Failed)
      {
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, footerKeyId, succeeded: false, verifyRes.Error.Code, verifyRes.Error.Message);
         return new(verifyRes.Error);
      }

      var parsed = ParseAndValidatePayload(messageBytes, version, PasetoPurpose.Public, verifyRes.Success, footerText, opts, now);

      if (parsed.Failed)
      {
         EmitAudit(now, TokenAuditAction.PasetoValidationFailed, format, null, null, null, verifyRes.Success, succeeded: false, parsed.Error.Code, parsed.Error.Message);
         return parsed;
      }

      EmitAudit(now, TokenAuditAction.PasetoValidated, format, parsed.Success.Subject, parsed.Success.TenantId, parsed.Success.TokenId, verifyRes.Success, succeeded: true);
      return parsed;
   }

   private Result<PasetoValidationResult, TokenError> ParseAndValidatePayload(
      ReadOnlySpan<byte> payloadUtf8,
      PasetoVersion version,
      PasetoPurpose purpose,
      string verifiedKeyId,
      string? footerText,
      PasetoValidationOptions opts,
      DateTimeOffset now)
   {
      if (!StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(payloadUtf8))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO payload JSON is malformed or contains duplicate keys."));
      }

      string? sub = null;
      string? iss = null;
      string? aud = null;
      string? jti = null;
      string? tid = null;
      string? prm = null;
      DateTimeOffset? iat = null;
      DateTimeOffset? nbf = null;
      DateTimeOffset? exp = null;
      DateTimeOffset? authTime = null;
      List<string>? scopes = null;
      var seenScopeClaim = false;
      List<string>? roles = null;
      List<string>? amr = null;
      List<TokenClaim>? custom = null;

      try
      {
         var reader = new Utf8JsonReader(payloadUtf8);
         reader.Read();

         while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
         {
            var name = reader.GetString()!;
            reader.Read();

            switch (name)
            {
               case "sub":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'sub' claim must be a string."));
                  }

                  sub = reader.GetString();
                  break;

               case "iss":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'iss' claim must be a string."));
                  }

                  iss = reader.GetString();
                  break;

               case "aud":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'aud' claim must be a string."));
                  }

                  aud = reader.GetString();
                  break;

               case "jti":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'jti' claim must be a string."));
                  }

                  jti = reader.GetString();

                  if (!string.IsNullOrEmpty(jti) && !IsValidTokenId(jti.AsSpan()))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'jti' claim contains invalid whitespace, control characters, or exceeds maximum length."));
                  }

                  break;

               case "tid":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'tid' claim must be a string."));
                  }

                  tid = reader.GetString();
                  break;

               case "prm":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'prm' claim must be a string."));
                  }

                  prm = reader.GetString();
                  break;

               case "exp":
                  if (!StrictJsonClaimsCodec.TryParsePasetoRfc3339(ref reader, out var parsedExp))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'exp' claim is invalid."));
                  }

                  exp = parsedExp;
                  break;

               case "nbf":
                  if (!StrictJsonClaimsCodec.TryParsePasetoRfc3339(ref reader, out var parsedNbf))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'nbf' claim is invalid."));
                  }

                  nbf = parsedNbf;
                  break;

               case "iat":
                  if (!StrictJsonClaimsCodec.TryParsePasetoRfc3339(ref reader, out var parsedIat))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'iat' claim is invalid."));
                  }

                  iat = parsedIat;
                  break;

               case "auth_time":
                  if (!StrictJsonClaimsCodec.TryParsePasetoRfc3339(ref reader, out var parsedAuthTime))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'auth_time' claim is invalid."));
                  }

                  authTime = parsedAuthTime;
                  break;

               case "scope":
               case "scp":
                  if (seenScopeClaim)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO payload cannot contain both 'scope' and 'scp' claims."));
                  }

                  seenScopeClaim = true;
                  scopes ??= new List<string>(4);

                  if (!StrictJsonClaimsCodec.TryReadScopeList(ref reader, scopes))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO scope claim is invalid."));
                  }

                  break;

               case "roles":
                  roles ??= new List<string>(2);

                  if (!StrictJsonClaimsCodec.TryReadStringArrayOrSingle(ref reader, roles))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'roles' claim is invalid."));
                  }

                  break;

               case "amr":
                  amr ??= new List<string>(2);

                  if (!StrictJsonClaimsCodec.TryReadStringArrayOrSingle(ref reader, amr))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'amr' claim is invalid."));
                  }

                  break;

               default:
                  if (StrictJsonClaimsCodec.TryReadScalarClaim(ref reader, name, out var claim))
                  {
                     custom ??= new List<TokenClaim>(2);
                     custom.Add(claim);
                  }

                  break;
            }
         }
      }
      catch (Exception ex) when (ex is JsonException or InvalidOperationException)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO payload JSON is malformed."));
      }

      var skew = opts.ClockSkew >= TimeSpan.Zero ? opts.ClockSkew : TimeSpan.Zero;

      if (opts.RequireExpiration && !exp.HasValue)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'exp' claim is required."));
      }

      if (exp.HasValue && now >= exp.Value && now - exp.Value >= skew)
      {
         return new(TokenError.Expired("PASETO token has expired."));
      }

      if (nbf.HasValue && nbf.Value > now && nbf.Value - now > skew)
      {
         return new(TokenError.Create(TokenErrorCode.NotYetValid, "PASETO token is not yet valid (nbf)."));
      }

      if (iat.HasValue && iat.Value > now && iat.Value - now > skew)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidIssuedAt, "PASETO 'iat' claim is in the future."));
      }

      if (opts.MinIssuedAtUtc.HasValue && (!iat.HasValue || iat.Value < opts.MinIssuedAtUtc.Value))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidIssuedAt, "PASETO token was issued before the minimum allowed timestamp."));
      }

      if (!string.IsNullOrEmpty(opts.ExpectedIssuer) && !string.Equals(iss, opts.ExpectedIssuer, StringComparison.Ordinal))
      {
         return new(TokenError.Create(TokenErrorCode.IssuerMismatch, "PASETO issuer does not match expected issuer."));
      }

      if (!string.IsNullOrEmpty(opts.ExpectedAudience) && !string.Equals(aud, opts.ExpectedAudience, StringComparison.Ordinal))
      {
         return new(TokenError.Create(TokenErrorCode.AudienceMismatch, "PASETO audience does not match expected audience."));
      }

      if (!string.IsNullOrEmpty(opts.ExpectedSubject) && !string.Equals(sub, opts.ExpectedSubject, StringComparison.Ordinal))
      {
         return new(TokenError.Create(TokenErrorCode.SubjectMismatch, "PASETO subject does not match expected subject."));
      }

      if (opts.RequireTokenId && string.IsNullOrWhiteSpace(jti))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "PASETO 'jti' claim is required."));
      }

      if (opts.CheckRevocation
         && _revocationProvider is not null
         && !string.IsNullOrEmpty(jti))
      {
         if (_revocationProvider.IsRevoked(jti.AsSpan()))
         {
            return new(TokenError.Revoked("PASETO token has been revoked."));
         }

         if (exp.HasValue)
         {
            var postRevNow = _timeProvider.GetUtcNow();

            if (postRevNow >= exp.Value && postRevNow - exp.Value >= skew)
            {
               return new(TokenError.Expired("PASETO token has expired."));
            }
         }
      }

      var scopeArr = scopes is { Count: > 0 } ? scopes.ToArray() : [];
      var requiredScopes = opts.RequiredScopes ?? [];

      if (requiredScopes.Length > 0 && !StrictJsonClaimsCodec.HasAllRequiredScopes(scopeArr, requiredScopes))
      {
         return new(TokenError.Create(TokenErrorCode.ScopeInsufficient, "PASETO token does not hold all required scopes."));
      }

      return new(new PasetoValidationResult
      {
         Version = version,
         Purpose = purpose,
         VerifiedKeyId = verifiedKeyId,
         Footer = footerText,
         Subject = sub,
         Issuer = iss,
         Audience = aud,
         TokenId = jti,
         TenantId = tid,
         IssuedAtUtc = iat,
         NotBeforeUtc = nbf,
         ExpiresAtUtc = exp,
         AuthTimeUtc = authTime,
         Scopes = scopeArr,
         Roles = roles is { Count: > 0 } ? roles.ToArray() : [],
         PermissionMask = prm,
         AuthMethods = amr is { Count: > 0 } ? amr.ToArray() : [],
         CustomClaims = custom is { Count: > 0 } ? custom.ToArray() : []
      });
   }

   private string ResolveAsymmetricKeyId(PasetoVersion version, string? requestedKeyId, DateTimeOffset now)
   {
      if (!string.IsNullOrWhiteSpace(requestedKeyId))
      {
         return requestedKeyId;
      }

      var expectedAlg = version == PasetoVersion.V3
         ? AsymmetricKeyAlgorithm.EcdsaP384
         : AsymmetricKeyAlgorithm.Ed25519;

      var keys = _asymmetricKeyProvider!.GetPublicKeys();

      for (var i = keys.Count - 1; i >= 0; i--)
      {
         var k = keys[i];

         if (k.IsActive
            && !k.IsRevoked
            && (!k.ExpiresAtUtc.HasValue || now < k.ExpiresAtUtc.Value)
            && k.Algorithm == expectedAlg)
         {
            return k.KeyId;
         }
      }

      return string.Empty;
   }

   private static void WritePayloadJson(
      IBufferWriter<byte> output,
      PasetoIssueRequest request,
      DateTimeOffset issuedAt,
      DateTimeOffset expiresAt,
      string tokenId)
   {
      using var writer = new Utf8JsonWriter(output);
      writer.WriteStartObject();
      writer.WriteString("sub"u8, request.Subject);

      if (!string.IsNullOrEmpty(request.Issuer))
      {
         writer.WriteString("iss"u8, request.Issuer);
      }

      if (!string.IsNullOrEmpty(request.Audience))
      {
         writer.WriteString("aud"u8, request.Audience);
      }

      writer.WriteString("jti"u8, tokenId);
      writer.WriteString("iat"u8, issuedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));

      if (request.NotBeforeUtc.HasValue)
      {
         writer.WriteString("nbf"u8, request.NotBeforeUtc.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
      }

      writer.WriteString("exp"u8, expiresAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));

      if (request.AuthTimeUtc.HasValue)
      {
         writer.WriteString("auth_time"u8, request.AuthTimeUtc.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
      }

      if (!string.IsNullOrEmpty(request.TenantId))
      {
         writer.WriteString("tid"u8, request.TenantId);
      }

      var scopes = request.Scopes ?? [];

      if (scopes.Length > 0)
      {
         writer.WriteString("scope"u8, string.Join(' ', scopes));
      }

      var roles = request.Roles ?? [];

      if (roles.Length > 0)
      {
         writer.WriteStartArray("roles"u8);

         for (var i = 0; i < roles.Length; i++)
         {
            writer.WriteStringValue(roles[i]);
         }

         writer.WriteEndArray();
      }

      if (!string.IsNullOrEmpty(request.PermissionMask))
      {
         writer.WriteString("prm"u8, request.PermissionMask);
      }

      var authMethods = request.AuthMethods ?? [];

      if (authMethods.Length > 0)
      {
         writer.WriteStartArray("amr"u8);

         for (var i = 0; i < authMethods.Length; i++)
         {
            writer.WriteStringValue(authMethods[i]);
         }

         writer.WriteEndArray();
      }

      var customClaims = request.CustomClaims ?? [];

      if (customClaims.Length > 0)
      {
         StrictJsonClaimsCodec.WriteCustomClaims(writer, customClaims);
      }

      writer.WriteEndObject();
   }

   private static void WriteFooterJson(IBufferWriter<byte> output, string keyId)
   {
      using var writer = new Utf8JsonWriter(output);
      writer.WriteStartObject();
      writer.WriteString("kid"u8, keyId);
      writer.WriteEndObject();
   }

   private static bool TryExtractFooterKeyId(ReadOnlySpan<byte> footerBytes, out string? keyId)
   {
      keyId = null;

      if (footerBytes.IsEmpty)
      {
         return true;
      }

      var start = 0;

      while (start < footerBytes.Length && footerBytes[start] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
      {
         start++;
      }

      if (start >= footerBytes.Length || footerBytes[start] != (byte)'{')
      {
         return true;
      }

      var trimmedFooter = footerBytes[start..];

      if (!StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(trimmedFooter, maxDepth: 2))
      {
         return false;
      }

      try
      {
         var reader = new Utf8JsonReader(trimmedFooter);
         reader.Read();

         while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
         {
            var prop = reader.GetString()!;
            reader.Read();

            if (string.Equals(prop, "kid", StringComparison.Ordinal))
            {
               if (reader.TokenType != JsonTokenType.String)
               {
                  return false;
               }

               keyId = reader.GetString();

               if (keyId is not null && !IsValidFooterKeyId(keyId.AsSpan()))
               {
                  keyId = null;
                  return false;
               }
            }
            else
            {
               reader.Skip();
            }
         }

         return true;
      }
      catch (Exception ex) when (ex is JsonException or InvalidOperationException)
      {
         return false;
      }
   }

   private static bool HasReservedOrDuplicateCustomClaims(ReadOnlySpan<TokenClaim> claims)
   {
      if (claims.IsEmpty)
      {
         return false;
      }

      for (var i = 0; i < claims.Length; i++)
      {
         var name = claims[i].Name;

         if (string.IsNullOrWhiteSpace(name) || StrictJsonClaimsCodec.HasUnpairedSurrogates(name.AsSpan()))
         {
            return true;
         }

         if (name is "sub" or "iss" or "aud" or "jti" or "iat" or "nbf" or "exp" or "auth_time" or "tid" or "scope" or "scp" or "roles" or "prm" or "amr")
         {
            return true;
         }

         for (var j = i + 1; j < claims.Length; j++)
         {
            if (string.Equals(name, claims[j].Name, StringComparison.Ordinal))
            {
               return true;
            }
         }
      }

      return false;
   }

   private static bool HasInvalidScopeItems(ReadOnlySpan<string> scopes)
   {
      for (var i = 0; i < scopes.Length; i++)
      {
         var scope = scopes[i];

         if (string.IsNullOrWhiteSpace(scope))
         {
            return true;
         }

         for (var j = 0; j < scope.Length; j++)
         {
            if (char.IsWhiteSpace(scope[j]) || char.IsControl(scope[j]))
            {
               return true;
            }
         }
      }

      return false;
   }

   private static bool IsValidFooterKeyId(ReadOnlySpan<char> keyId)
   {
      if (keyId.IsEmpty || keyId.IsWhiteSpace() || keyId.Length > 128)
      {
         return false;
      }

      for (var i = 0; i < keyId.Length; i++)
      {
         if (char.IsControl(keyId[i]))
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsValidTokenId(ReadOnlySpan<char> tokenId)
   {
      if (tokenId.IsEmpty || tokenId.Length > 256 || char.IsWhiteSpace(tokenId[0]) || char.IsWhiteSpace(tokenId[^1]))
      {
         return false;
      }

      for (var i = 0; i < tokenId.Length; i++)
      {
         if (char.IsControl(tokenId[i]))
         {
            return false;
         }
      }

      return true;
   }

   private static bool HasInvalidStringArrayItems(ReadOnlySpan<string> items)
   {
      for (var i = 0; i < items.Length; i++)
      {
         var item = items[i];

         if (string.IsNullOrWhiteSpace(item))
         {
            return true;
         }

         for (var j = 0; j < item.Length; j++)
         {
            if (char.IsControl(item[j]))
            {
               return true;
            }
         }
      }

      return false;
   }

   private static string AssembleLocalToken(
      string header,
      ReadOnlySpan<byte> nonce,
      ReadOnlySpan<byte> ciphertext,
      ReadOnlySpan<byte> tag,
      ReadOnlySpan<byte> footer)
   {
      var rawLen = nonce.Length + ciphertext.Length + tag.Length;
      using var rawOwner = SpanOwner<byte>.Allocate(rawLen);
      var raw = rawOwner.Span;

      try
      {
         nonce.CopyTo(raw);
         ciphertext.CopyTo(raw[nonce.Length..]);
         tag.CopyTo(raw[(nonce.Length + ciphertext.Length)..]);
         return AssembleEncodedBody(header, raw, footer);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(raw);
      }
   }

   internal static string AssemblePasetoToken(
      string header,
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> signature,
      ReadOnlySpan<byte> footer)
   {
      var rawLen = message.Length + signature.Length;
      using var rawOwner = SpanOwner<byte>.Allocate(rawLen);
      var raw = rawOwner.Span;

      try
      {
         message.CopyTo(raw);
         signature.CopyTo(raw[message.Length..]);
         return AssembleEncodedBody(header, raw, footer);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(raw);
      }
   }

   private static string AssembleEncodedBody(string header, ReadOnlySpan<byte> rawBody, ReadOnlySpan<byte> footer)
   {
      var bodyCharLen = StrictBase64Url.GetEncodedLength(rawBody.Length);
      var footerCharLen = footer.IsEmpty ? 0 : StrictBase64Url.GetEncodedLength(footer.Length);
      var totalLen = header.Length + bodyCharLen + (footer.IsEmpty ? 0 : 1 + footerCharLen);

      using var charOwner = SpanOwner<char>.Allocate(totalLen);
      var dest = charOwner.Span;

      try
      {
         header.AsSpan().CopyTo(dest);
         var pos = header.Length;
         pos += StrictBase64Url.EncodeToChars(rawBody, dest[pos..]);

         if (!footer.IsEmpty)
         {
            dest[pos++] = '.';
            pos += StrictBase64Url.EncodeToChars(footer, dest[pos..]);
         }

         return new string(dest[..pos]);
      }
      finally
      {
         dest.Clear();
      }
   }

   private static bool TrySplitPaseto(
      ReadOnlySpan<char> token,
      int maxTokenLength,
      out PasetoVersion version,
      out PasetoPurpose purpose,
      out ReadOnlySpan<char> bodySegment,
      out ReadOnlySpan<char> footerSegment,
      out TokenError error)
   {
      version = default;
      purpose = default;
      bodySegment = default;
      footerSegment = default;
      error = default;

      if (token.IsEmpty)
      {
         error = TokenError.Malformed("PASETO token is empty.");
         return false;
      }

      if (token.Length > maxTokenLength)
      {
         error = TokenError.Create(TokenErrorCode.PayloadTooLarge, "PASETO token exceeds maximum permitted character length.");
         return false;
      }

      ReadOnlySpan<char> remainder;

      if (token.StartsWith("v4.local.", StringComparison.Ordinal))
      {
         version = PasetoVersion.V4;
         purpose = PasetoPurpose.Local;
         remainder = token[9..];
      }
      else if (token.StartsWith("v4.public.", StringComparison.Ordinal))
      {
         version = PasetoVersion.V4;
         purpose = PasetoPurpose.Public;
         remainder = token[10..];
      }
      else if (token.StartsWith("v3.local.", StringComparison.Ordinal))
      {
         version = PasetoVersion.V3;
         purpose = PasetoPurpose.Local;
         remainder = token[9..];
      }
      else if (token.StartsWith("v3.public.", StringComparison.Ordinal))
      {
         version = PasetoVersion.V3;
         purpose = PasetoPurpose.Public;
         remainder = token[10..];
      }
      else
      {
         error = TokenError.Create(TokenErrorCode.UnsupportedVersion, "Unsupported or malformed PASETO header.");
         return false;
      }

      if (remainder.IsEmpty)
      {
         error = TokenError.Malformed("PASETO body segment is empty.");
         return false;
      }

      var footerDot = remainder.IndexOf('.');

      if (footerDot < 0)
      {
         bodySegment = remainder;
         footerSegment = default;
         return true;
      }

      bodySegment = remainder[..footerDot];
      footerSegment = remainder[(footerDot + 1)..];

      if (bodySegment.IsEmpty || footerSegment.IsEmpty || footerSegment.IndexOf('.') >= 0)
      {
         error = TokenError.Malformed("PASETO token has invalid footer delimiter.");
         return false;
      }

      return true;
   }

   private static TokenFormat InferFormatFromPrefix(ReadOnlySpan<char> token)
   {
      if (token.StartsWith("v3.local.", StringComparison.Ordinal))
      {
         return TokenFormat.PasetoV3Local;
      }

      if (token.StartsWith("v3.public.", StringComparison.Ordinal))
      {
         return TokenFormat.PasetoV3Public;
      }

      if (token.StartsWith("v4.public.", StringComparison.Ordinal))
      {
         return TokenFormat.PasetoV4Public;
      }

      return TokenFormat.PasetoV4Local;
   }

   private static bool IsVersionAllowed(PasetoVersion version, PasetoVersion[]? allowed)
   {
      if (allowed is null || allowed.Length == 0)
      {
         return false;
      }

      for (var i = 0; i < allowed.Length; i++)
      {
         if (allowed[i] == version)
         {
            return true;
         }
      }

      return false;
   }

   private static bool IsPurposeAllowed(PasetoPurpose purpose, PasetoPurpose[]? allowed)
   {
      if (allowed is null || allowed.Length == 0)
      {
         return false;
      }

      for (var i = 0; i < allowed.Length; i++)
      {
         if (allowed[i] == purpose)
         {
            return true;
         }
      }

      return false;
   }

   private static TokenFormat GetTokenFormat(PasetoVersion version, PasetoPurpose purpose)
      => (version, purpose) switch
      {
         (PasetoVersion.V3, PasetoPurpose.Local) => TokenFormat.PasetoV3Local,
         (PasetoVersion.V3, PasetoPurpose.Public) => TokenFormat.PasetoV3Public,
         (PasetoVersion.V4, PasetoPurpose.Local) => TokenFormat.PasetoV4Local,
         _ => TokenFormat.PasetoV4Public
      };

   private void EmitAudit(
      DateTimeOffset now,
      TokenAuditAction action,
      TokenFormat format,
      string? subjectId,
      string? tenantId,
      string? tokenId,
      string? keyId,
      bool succeeded,
      TokenErrorCode errorCode = TokenErrorCode.None,
      string? detail = null)
   {
      var evt = new TokenAuditEvent(
         now,
         action,
         format,
         subjectId,
         tenantId,
         tokenId,
         keyId,
         succeeded,
         errorCode,
         detail);

      ShieldedAuditDispatcher.Emit(_auditSink, in evt);
   }
}
