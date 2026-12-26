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

namespace Beskar.Tokens.Jwt;

/// <summary>
/// Reflection-free, Span-based RFC 7519 / RFC 7515 JWT issuer, validator, and RFC 7517 JWKS exporter.
/// Enforces unconditional <c>alg: none</c> rejection, strict algorithm allow-lists, duplicate JSON key rejection,
/// critical header (<c>crit</c>) fail-closed checks, strict canonical Base64Url decoding, key rotation, and revocation.
/// </summary>
public sealed class JwtTokenService : IJwtTokenService
{
   private const int MaxSymmetricKeyBytes = 128;
   private const int MaxSignatureBytes = 4627;

   private readonly ISymmetricTokenKeyProvider? _symmetricKeyProvider;
   private readonly IAsymmetricTokenKeyProvider? _asymmetricKeyProvider;
   private readonly ITokenRevocationProvider? _revocationProvider;
   private readonly ITokenAuditSink _auditSink;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="JwtTokenService"/>.</summary>
   public JwtTokenService(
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
   public Result<string, TokenError> Issue(JwtIssueRequest request)
   {
      ArgumentNullException.ThrowIfNull(request);

      if (!request.Algorithm.IsFastDefined())
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "Unsupported JWT algorithm."));
      }

      if (string.IsNullOrWhiteSpace(request.Subject))
      {
         return new(TokenError.InvalidArgument("JWT Subject (sub) must not be empty."));
      }

      if (request.Lifetime <= TimeSpan.Zero)
      {
         return new(TokenError.InvalidArgument("JWT Lifetime must be positive."));
      }

      if (!string.IsNullOrEmpty(request.Type) && !IsValidHeaderType(request.Type.AsSpan()))
      {
         return new(TokenError.InvalidArgument("JWT Type header cannot contain control characters, be whitespace-only, or exceed 128 characters."));
      }

      var customClaims = request.CustomClaims ?? [];
      var scopes = request.Scopes ?? [];
      var audiences = request.Audiences ?? [];
      var roles = request.Roles ?? [];
      var authMethods = request.AuthMethods ?? [];

      if (HasReservedOrDuplicateCustomClaims(customClaims))
      {
         return new(TokenError.InvalidArgument("JWT CustomClaims cannot contain duplicate names or reserved JWT claim names."));
      }

      if (HasInvalidScopeItems(scopes))
      {
         return new(TokenError.InvalidArgument("JWT Scopes entries must be non-empty and cannot contain whitespace or control characters."));
      }

      if (HasInvalidStringArrayItems(audiences) || HasInvalidStringArrayItems(roles) || HasInvalidStringArrayItems(authMethods))
      {
         return new(TokenError.InvalidArgument("JWT Audiences, Roles, and AuthMethods entries must be non-empty and cannot contain control characters."));
      }

      var now = _timeProvider.GetUtcNow();

      if (request.Lifetime > DateTimeOffset.MaxValue - now)
      {
         return new(TokenError.InvalidArgument("JWT Lifetime exceeds maximum representable timestamp."));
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
            return new(TokenError.InvalidArgument("JWT TokenId cannot contain leading/trailing whitespace, control characters, or exceed 256 characters."));
         }

         tokenId = request.TokenId;
      }

      var isSymmetric = IsSymmetricAlgorithm(request.Algorithm);
      Span<byte> symKeyBuf = stackalloc byte[MaxSymmetricKeyBytes];
      var symKeyLen = 0;
      var pinKeyId = !string.IsNullOrWhiteSpace(request.KeyId);

      try
      {
         using var payloadWriter = new ZeroingPooledBufferWriter(512);
         WritePayloadJson(payloadWriter, request, now, expiresAt, tokenId);
         var payloadBytes = payloadWriter.WrittenSpan;

         string resolvedKeyId;

         if (isSymmetric)
         {
            if (_symmetricKeyProvider is null)
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No symmetric key provider is configured for HMAC JWT issuance."));
            }

            if (pinKeyId)
            {
               var expRes = _symmetricKeyProvider.TryExportKey(request.KeyId.AsSpan(), symKeyBuf, out symKeyLen);

               if (expRes.Failed)
               {
                  return new(expRes.Error);
               }

               resolvedKeyId = request.KeyId!;
            }
            else
            {
               var expRes = _symmetricKeyProvider.TryExportActiveKey(symKeyBuf, out resolvedKeyId, out symKeyLen);

               if (expRes.Failed)
               {
                  return new(expRes.Error);
               }
            }

            var minKeyLen = GetMinimumHmacKeyLength(request.Algorithm);

            if (symKeyLen < minKeyLen)
            {
               return new(TokenError.Create(
                  TokenErrorCode.KeyPurposeMismatch,
                  $"Algorithm '{request.Algorithm.ToFastString()}' requires at least {minKeyLen.ToString(CultureInfo.InvariantCulture)} bytes of symmetric key material."));
            }

            return SignAndAssembleJwt(
               request,
               resolvedKeyId,
               payloadBytes,
               isSymmetric: true,
               symKeyBuf[..symKeyLen],
               now,
               tokenId);
         }

         if (_asymmetricKeyProvider is null)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No asymmetric key provider is configured for asymmetric JWT issuance."));
         }

         var maxAttempts = pinKeyId ? 1 : 4;
         TokenError lastError = default;

         for (var attempt = 0; attempt < maxAttempts; attempt++)
         {
            var resolveNow = attempt == 0 ? now : _timeProvider.GetUtcNow();
            resolvedKeyId = ResolveAsymmetricKeyIdForHeader(request.Algorithm, request.KeyId, resolveNow);

            if (string.IsNullOrEmpty(resolvedKeyId))
            {
               return new(TokenError.Create(TokenErrorCode.KeyNotFound, $"No active asymmetric key found for '{request.Algorithm.ToFastString()}'."));
            }

            var signed = SignAndAssembleJwt(
               request,
               resolvedKeyId,
               payloadBytes,
               isSymmetric: false,
               symKey: default,
               resolveNow,
               tokenId);

            if (!signed.Failed)
            {
               return signed;
            }

            lastError = signed.Error;

            if (pinKeyId || signed.Error.Code is not (TokenErrorCode.KeyNotFound or TokenErrorCode.KeyRevoked or TokenErrorCode.KeyExpired))
            {
               return signed;
            }
         }

         return new(lastError);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(symKeyBuf);
      }
   }

   private Result<string, TokenError> SignAndAssembleJwt(
      JwtIssueRequest request,
      string resolvedKeyId,
      ReadOnlySpan<byte> payloadBytes,
      bool isSymmetric,
      ReadOnlySpan<byte> symKey,
      DateTimeOffset now,
      string tokenId)
   {
      using var headerWriter = new ZeroingPooledBufferWriter(128);
      WriteHeaderJson(headerWriter, request.Algorithm, resolvedKeyId, request.Type);

      var headerBytes = headerWriter.WrittenSpan;
      var b64HeaderLen = StrictBase64Url.GetEncodedLength(headerBytes.Length);
      var b64PayloadLen = StrictBase64Url.GetEncodedLength(payloadBytes.Length);
      var signingInputLen = b64HeaderLen + 1 + b64PayloadLen;

      using var signingInputOwner = SpanOwner<byte>.Allocate(signingInputLen);
      var signingInput = signingInputOwner.Span;
      using var signatureOwner = SpanOwner<byte>.Allocate(GetSignatureBufferCapacity(request.Algorithm));
      var signatureBuf = signatureOwner.Span;

      try
      {
         StrictBase64Url.EncodeToUtf8(headerBytes, signingInput[..b64HeaderLen]);
         signingInput[b64HeaderLen] = (byte)'.';
         StrictBase64Url.EncodeToUtf8(payloadBytes, signingInput[(b64HeaderLen + 1)..]);

         int signatureLen;

         if (isSymmetric)
         {
            signatureLen = ComputeHmac(request.Algorithm, symKey, signingInput, signatureBuf);
         }
         else
         {
            var signRes = _asymmetricKeyProvider!.TrySignJwt(
               request.Algorithm,
               signingInput,
               signatureBuf,
               out signatureLen,
               resolvedKeyId);

            if (signRes.Failed)
            {
               return new(signRes.Error);
            }
         }

         var b64SigLen = StrictBase64Url.GetEncodedLength(signatureLen);
         var totalChars = signingInputLen + 1 + b64SigLen;

         using var tokenCharOwner = SpanOwner<char>.Allocate(totalChars);
         var tokenChars = tokenCharOwner.Span;

         try
         {
            Encoding.ASCII.GetChars(signingInput, tokenChars[..signingInputLen]);
            tokenChars[signingInputLen] = '.';
            StrictBase64Url.EncodeToChars(signatureBuf[..signatureLen], tokenChars[(signingInputLen + 1)..]);

            var token = new string(tokenChars);
            EmitAudit(now, TokenAuditAction.JwtIssued, request.Subject, request.TenantId, tokenId, resolvedKeyId, succeeded: true);
            return new(token);
         }
         finally
         {
            tokenChars.Clear();
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(signingInput);
         CryptographicOperations.ZeroMemory(signatureBuf);
      }
   }

   /// <inheritdoc />
   public Result<JwtHeader, TokenError> PeekHeader(ReadOnlySpan<char> token)
   {
      if (!TrySplitCompactJws(token, maxTokenLength: 65_536, out var headerSegment, out _, out _, out _, out var splitError))
      {
         return new(splitError);
      }

      if (!StrictBase64Url.TryGetExactDecodedLength(headerSegment.Length, out var decodedLen) || decodedLen is <= 0 or > 4096)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header Base64Url segment is invalid or oversized."));
      }

      using var headerOwner = SpanOwner<byte>.Allocate(decodedLen);

      try
      {
         if (!StrictBase64Url.TryDecodeFromChars(headerSegment, headerOwner.Span, out var headerBytesLen))
         {
            return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header is not valid canonical Base64Url."));
         }

         return ParseHeaderJson(headerOwner.Span[..headerBytesLen]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(headerOwner.Span);
      }
   }

   /// <inheritdoc />
   public Result<JwtValidationResult, TokenError> Validate(
      ReadOnlySpan<char> token,
      JwtValidationOptions? options = null)
   {
      var opts = options ?? new JwtValidationOptions();
      var now = _timeProvider.GetUtcNow();

      if (!TrySplitCompactJws(token, opts.MaxTokenLength, out var headerSegment, out var payloadSegment, out var signatureSegment, out var signingInputChars, out var splitError))
      {
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, null, succeeded: false, splitError.Code, splitError.Message);
         return new(splitError);
      }

      if (!StrictBase64Url.TryGetExactDecodedLength(headerSegment.Length, out var headerDecodedLen) || headerDecodedLen is <= 0 or > 4096)
      {
         var err = TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header Base64Url length is invalid.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      Result<JwtHeader, TokenError> headerResult;

      using (var headerOwner = SpanOwner<byte>.Allocate(headerDecodedLen))
      {
         try
         {
            if (!StrictBase64Url.TryDecodeFromChars(headerSegment, headerOwner.Span, out var headerByteLen))
            {
               var err = TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header is not valid canonical Base64Url.");
               EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, null, succeeded: false, err.Code, err.Message);
               return new(err);
            }

            headerResult = ParseHeaderJson(headerOwner.Span[..headerByteLen]);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(headerOwner.Span);
         }
      }

      if (headerResult.Failed)
      {
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, null, succeeded: false, headerResult.Error.Code, headerResult.Error.Message);
         return new(headerResult.Error);
      }

      var header = headerResult.Success;

      if (!IsAlgorithmAllowed(header.Algorithm, opts.AllowedAlgorithms))
      {
         var err = TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, $"JWT algorithm '{GetJwsAlgorithmName(header.Algorithm)}' is not permitted.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, header.KeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!string.IsNullOrEmpty(opts.RequiredType)
         && !string.Equals(header.Type, opts.RequiredType, StringComparison.OrdinalIgnoreCase))
      {
         var err = TokenError.Create(TokenErrorCode.InvalidHeader, "JWT typ header does not match RequiredType.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, header.KeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (opts.RequireKeyId && string.IsNullOrEmpty(header.KeyId))
      {
         var err = TokenError.Create(TokenErrorCode.InvalidHeader, "JWT 'kid' header is required.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!StrictBase64Url.IsCanonicalBase64Url(payloadSegment))
      {
         var err = TokenError.Create(TokenErrorCode.InvalidPayload, "JWT payload is not valid canonical Base64Url.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, header.KeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!StrictBase64Url.TryGetExactDecodedLength(signatureSegment.Length, out var sigDecodedLen)
         || !IsValidSignatureLengthForAlgorithm(header.Algorithm, sigDecodedLen))
      {
         var err = TokenError.InvalidSignature("JWT signature length is invalid.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, header.KeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      using var signatureOwner = SpanOwner<byte>.Allocate(sigDecodedLen);
      var signatureBytes = signatureOwner.Span;
      Result<string, TokenError> verifyRes;

      try
      {
         if (!StrictBase64Url.TryDecodeFromChars(signatureSegment, signatureBytes, out var sigWritten) || sigWritten != sigDecodedLen)
         {
            var err = TokenError.InvalidSignature("JWT signature is not valid canonical Base64Url.");
            EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, header.KeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         using var signingInputOwner = SpanOwner<byte>.Allocate(signingInputChars.Length);
         var signingInputBytes = signingInputOwner.Span;

         try
         {
            Encoding.ASCII.GetBytes(signingInputChars, signingInputBytes);
            verifyRes = VerifySignature(header, signingInputBytes, signatureBytes[..sigWritten]);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(signingInputBytes);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(signatureBytes);
      }

      if (verifyRes.Failed)
      {
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, header.KeyId, succeeded: false, verifyRes.Error.Code, verifyRes.Error.Message);
         return new(verifyRes.Error);
      }

      var verifiedKeyId = verifyRes.Success;

      if (!StrictBase64Url.TryGetExactDecodedLength(payloadSegment.Length, out var payloadDecodedLen) || payloadDecodedLen <= 0)
      {
         var err = TokenError.Create(TokenErrorCode.InvalidPayload, "JWT payload Base64Url segment is invalid.");
         EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, verifiedKeyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      using var payloadOwner = SpanOwner<byte>.Allocate(payloadDecodedLen);
      var payloadSpan = payloadOwner.Span;

      try
      {
         if (!StrictBase64Url.TryDecodeFromChars(payloadSegment, payloadSpan, out var payloadByteLen))
         {
            var err = TokenError.Create(TokenErrorCode.InvalidPayload, "JWT payload is not valid canonical Base64Url.");
            EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, verifiedKeyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         var parsePayloadRes = ParseAndValidatePayload(payloadSpan[..payloadByteLen], header, verifiedKeyId, opts, now);

         if (parsePayloadRes.Failed)
         {
            EmitAudit(now, TokenAuditAction.JwtValidationFailed, null, null, null, verifiedKeyId, succeeded: false, parsePayloadRes.Error.Code, parsePayloadRes.Error.Message);
            return parsePayloadRes;
         }

         var validated = parsePayloadRes.Success;
         EmitAudit(now, TokenAuditAction.JwtValidated, validated.Subject, validated.TenantId, validated.TokenId, verifiedKeyId, succeeded: true);
         return parsePayloadRes;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(payloadSpan);
      }
   }

   /// <inheritdoc />
   public string ExportJwksJson()
   {
      var keys = _asymmetricKeyProvider?.GetPublicKeys() ?? [];
      var now = _timeProvider.GetUtcNow();
      using var buffer = new ZeroingPooledBufferWriter(512);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteStartArray("keys"u8);

         for (var i = 0; i < keys.Count; i++)
         {
            var info = keys[i];

            if (info.IsRevoked || (info.ExpiresAtUtc.HasValue && now >= info.ExpiresAtUtc.Value))
            {
               continue;
            }

            WriteJwkEntry(writer, in info);
         }

         writer.WriteEndArray();
         writer.WriteEndObject();
      }

      return Encoding.UTF8.GetString(buffer.WrittenSpan);
   }

   private static void WriteJwkEntry(Utf8JsonWriter writer, in AsymmetricPublicKeyInfo info)
   {
      if (info.Algorithm is AsymmetricKeyAlgorithm.MLDsa44 or AsymmetricKeyAlgorithm.MLDsa65 or AsymmetricKeyAlgorithm.MLDsa87)
      {
         var mldsaAlgName = info.Algorithm switch
         {
            AsymmetricKeyAlgorithm.MLDsa44 => "ML-DSA-44",
            AsymmetricKeyAlgorithm.MLDsa65 => "ML-DSA-65",
            _ => "ML-DSA-87"
         };

         writer.WriteStartObject();
         writer.WriteString("kty"u8, "AKP"u8);
         writer.WriteString("use"u8, "sig"u8);
         writer.WriteString("kid"u8, info.KeyId);
         writer.WriteString("alg"u8, mldsaAlgName);
         WriteBase64UrlProperty(writer, "pub"u8, info.PublicKeyBytes);
         writer.WriteEndObject();
         return;
      }

      if (info.Algorithm == AsymmetricKeyAlgorithm.Ed25519)
      {
         writer.WriteStartObject();
         writer.WriteString("kty"u8, "OKP"u8);
         writer.WriteString("use"u8, "sig"u8);
         writer.WriteString("kid"u8, info.KeyId);
         writer.WriteString("alg"u8, "EdDSA"u8);
         writer.WriteString("crv"u8, "Ed25519"u8);
         WriteBase64UrlProperty(writer, "x"u8, info.PublicKeyBytes);
         writer.WriteEndObject();
         return;
      }

      if (info.Algorithm is AsymmetricKeyAlgorithm.EcdsaP256 or AsymmetricKeyAlgorithm.EcdsaP384 or AsymmetricKeyAlgorithm.EcdsaP521)
      {
         using var ecdsa = ECDsa.Create();
         ecdsa.ImportSubjectPublicKeyInfo(info.PublicKeyBytes, out _);
         var ecParams = ecdsa.ExportParameters(includePrivateParameters: false);

         var (crv, alg, coordLen) = info.Algorithm switch
         {
            AsymmetricKeyAlgorithm.EcdsaP256 => ("P-256", "ES256", 32),
            AsymmetricKeyAlgorithm.EcdsaP384 => ("P-384", "ES384", 48),
            _ => ("P-521", "ES512", 66)
         };

         Span<byte> xPadded = stackalloc byte[coordLen];
         Span<byte> yPadded = stackalloc byte[coordLen];
         CopyRightAligned(ecParams.Q.X, xPadded);
         CopyRightAligned(ecParams.Q.Y, yPadded);

         writer.WriteStartObject();
         writer.WriteString("kty"u8, "EC"u8);
         writer.WriteString("use"u8, "sig"u8);
         writer.WriteString("kid"u8, info.KeyId);
         writer.WriteString("alg"u8, alg);
         writer.WriteString("crv"u8, crv);
         WriteBase64UrlProperty(writer, "x"u8, xPadded);
         WriteBase64UrlProperty(writer, "y"u8, yPadded);
         writer.WriteEndObject();
         return;
      }

      if (info.Algorithm is AsymmetricKeyAlgorithm.Rsa2048 or AsymmetricKeyAlgorithm.Rsa3072 or AsymmetricKeyAlgorithm.Rsa4096)
      {
         using var rsa = RSA.Create();
         rsa.ImportSubjectPublicKeyInfo(info.PublicKeyBytes, out _);
         var rsaParams = rsa.ExportParameters(includePrivateParameters: false);

         writer.WriteStartObject();
         writer.WriteString("kty"u8, "RSA"u8);
         writer.WriteString("use"u8, "sig"u8);
         writer.WriteString("kid"u8, info.KeyId);
         WriteBase64UrlProperty(writer, "n"u8, rsaParams.Modulus);
         WriteBase64UrlProperty(writer, "e"u8, rsaParams.Exponent);
         writer.WriteEndObject();
      }
   }

   private static void CopyRightAligned(byte[]? source, Span<byte> destination)
   {
      destination.Clear();

      if (source is null || source.Length == 0)
      {
         return;
      }

      var offset = destination.Length - source.Length;

      if (offset >= 0)
      {
         source.CopyTo(destination[offset..]);
      }
      else
      {
         source.AsSpan(^destination.Length).CopyTo(destination);
      }
   }

   private static void WriteBase64UrlProperty(Utf8JsonWriter writer, ReadOnlySpan<byte> propertyNameUtf8, ReadOnlySpan<byte> bytes)
   {
      var encodedLen = StrictBase64Url.GetEncodedLength(bytes.Length);
      using var owner = SpanOwner<byte>.Allocate(encodedLen);
      StrictBase64Url.EncodeToUtf8(bytes, owner.Span);
      writer.WriteString(propertyNameUtf8, owner.Span);
   }

   private string ResolveAsymmetricKeyIdForHeader(JwtAlgorithm algorithm, string? requestedKeyId, DateTimeOffset now)
   {
      if (!string.IsNullOrWhiteSpace(requestedKeyId))
      {
         return requestedKeyId;
      }

      var keys = _asymmetricKeyProvider!.GetPublicKeys();

      for (var i = keys.Count - 1; i >= 0; i--)
      {
         var k = keys[i];

         if (!k.IsActive || k.IsRevoked || (k.ExpiresAtUtc.HasValue && now >= k.ExpiresAtUtc.Value))
         {
            continue;
         }

         if (IsAsymmetricAlgorithmCompatible(k.Algorithm, algorithm))
         {
            return k.KeyId;
         }
      }

      return string.Empty;
   }

   private Result<string, TokenError> VerifySignature(
      JwtHeader header,
      ReadOnlySpan<byte> signingInputBytes,
      ReadOnlySpan<byte> candidateSignature)
   {
      if (IsSymmetricAlgorithm(header.Algorithm))
      {
         if (_symmetricKeyProvider is null)
         {
            return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No symmetric key provider is configured."));
         }

         var expectedMacLen = GetMinimumHmacKeyLength(header.Algorithm);

         if (candidateSignature.Length != expectedMacLen)
         {
            return new(TokenError.InvalidSignature("JWT HMAC signature length does not match algorithm."));
         }

         Span<byte> keyBuf = stackalloc byte[MaxSymmetricKeyBytes];
         Span<byte> expectedMac = stackalloc byte[64];

         try
         {
            string resolvedKeyId;
            int keyLen;

            if (!string.IsNullOrEmpty(header.KeyId))
            {
               var exp = _symmetricKeyProvider.TryExportKey(header.KeyId.AsSpan(), keyBuf, out keyLen);

               if (exp.Failed)
               {
                  return new(exp.Error);
               }

               resolvedKeyId = header.KeyId;
            }
            else
            {
               var exp = _symmetricKeyProvider.TryExportActiveKey(keyBuf, out resolvedKeyId, out keyLen);

               if (exp.Failed)
               {
                  return new(exp.Error);
               }
            }

            if (keyLen < expectedMacLen)
            {
               return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "Symmetric key is shorter than minimum algorithm requirement."));
            }

            var written = ComputeHmac(header.Algorithm, keyBuf[..keyLen], signingInputBytes, expectedMac);

            if (!CryptographicOperations.FixedTimeEquals(expectedMac[..written], candidateSignature))
            {
               return new(TokenError.InvalidSignature());
            }

            return new(resolvedKeyId);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(keyBuf);
            CryptographicOperations.ZeroMemory(expectedMac);
         }
      }

      if (_asymmetricKeyProvider is null)
      {
         return new(TokenError.Create(TokenErrorCode.KeyNotFound, "No asymmetric key provider is configured."));
      }

      return _asymmetricKeyProvider.TryVerifyJwt(
         header.Algorithm,
         header.KeyId.AsSpan(),
         signingInputBytes,
         candidateSignature);
   }

   private Result<JwtValidationResult, TokenError> ParseAndValidatePayload(
      ReadOnlySpan<byte> payloadUtf8,
      JwtHeader header,
      string verifiedKeyId,
      JwtValidationOptions opts,
      DateTimeOffset now)
   {
      if (!StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(payloadUtf8))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT payload JSON is malformed or contains duplicate keys."));
      }

      string? sub = null;
      string? iss = null;
      string? jti = null;
      string? tid = null;
      string? prm = null;
      DateTimeOffset? iat = null;
      DateTimeOffset? nbf = null;
      DateTimeOffset? exp = null;
      DateTimeOffset? authTime = null;
      List<string>? audiences = null;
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
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'sub' claim must be a string."));
                  }

                  sub = reader.GetString();
                  break;

               case "iss":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'iss' claim must be a string."));
                  }

                  iss = reader.GetString();
                  break;

               case "aud":
                  audiences ??= new List<string>(2);

                  if (!StrictJsonClaimsCodec.TryReadStringArrayOrSingle(ref reader, audiences))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'aud' claim must be a string or string array."));
                  }

                  break;

               case "jti":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'jti' claim must be a string."));
                  }

                  jti = reader.GetString();

                  if (!string.IsNullOrEmpty(jti) && !IsValidTokenId(jti.AsSpan()))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'jti' claim contains invalid whitespace, control characters, or exceeds maximum length."));
                  }

                  break;

               case "tid":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'tid' claim must be a string."));
                  }

                  tid = reader.GetString();
                  break;

               case "prm":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'prm' claim must be a string."));
                  }

                  prm = reader.GetString();
                  break;

               case "exp":
                  if (!StrictJsonClaimsCodec.TryParseJwtNumericDate(ref reader, out var parsedExp))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'exp' claim is invalid."));
                  }

                  exp = parsedExp;
                  break;

               case "nbf":
                  if (!StrictJsonClaimsCodec.TryParseJwtNumericDate(ref reader, out var parsedNbf))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'nbf' claim is invalid."));
                  }

                  nbf = parsedNbf;
                  break;

               case "iat":
                  if (!StrictJsonClaimsCodec.TryParseJwtNumericDate(ref reader, out var parsedIat))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'iat' claim is invalid."));
                  }

                  iat = parsedIat;
                  break;

               case "auth_time":
                  if (!StrictJsonClaimsCodec.TryParseJwtNumericDate(ref reader, out var parsedAuthTime))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'auth_time' claim is invalid."));
                  }

                  authTime = parsedAuthTime;
                  break;

               case "scope":
               case "scp":
                  if (seenScopeClaim)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT payload cannot contain both 'scope' and 'scp' claims."));
                  }

                  seenScopeClaim = true;
                  scopes ??= new List<string>(4);

                  if (!StrictJsonClaimsCodec.TryReadScopeList(ref reader, scopes))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT scope claim is invalid."));
                  }

                  break;

               case "roles":
                  roles ??= new List<string>(2);

                  if (!StrictJsonClaimsCodec.TryReadStringArrayOrSingle(ref reader, roles))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'roles' claim is invalid."));
                  }

                  break;

               case "amr":
                  amr ??= new List<string>(2);

                  if (!StrictJsonClaimsCodec.TryReadStringArrayOrSingle(ref reader, amr))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'amr' claim is invalid."));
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
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT payload JSON is malformed."));
      }

      var skew = opts.ClockSkew >= TimeSpan.Zero ? opts.ClockSkew : TimeSpan.Zero;

      if (opts.RequireExpiration && !exp.HasValue)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'exp' claim is required."));
      }

      if (exp.HasValue && now >= exp.Value && now - exp.Value >= skew)
      {
         return new(TokenError.Expired("JWT has expired."));
      }

      if (nbf.HasValue && nbf.Value > now && nbf.Value - now > skew)
      {
         return new(TokenError.Create(TokenErrorCode.NotYetValid, "JWT is not yet valid (nbf)."));
      }

      if (iat.HasValue && iat.Value > now && iat.Value - now > skew)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidIssuedAt, "JWT 'iat' claim is in the future."));
      }

      if (opts.MinIssuedAtUtc.HasValue && (!iat.HasValue || iat.Value < opts.MinIssuedAtUtc.Value))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidIssuedAt, "JWT was issued before the minimum allowed timestamp."));
      }

      if (!string.IsNullOrEmpty(opts.ExpectedIssuer) && !string.Equals(iss, opts.ExpectedIssuer, StringComparison.Ordinal))
      {
         return new(TokenError.Create(TokenErrorCode.IssuerMismatch, "JWT issuer does not match expected issuer."));
      }

      if (!string.IsNullOrEmpty(opts.ExpectedAudience))
      {
         var audMatched = false;

         if (audiences is not null)
         {
            for (var i = 0; i < audiences.Count; i++)
            {
               if (string.Equals(audiences[i], opts.ExpectedAudience, StringComparison.Ordinal))
               {
                  audMatched = true;
                  break;
               }
            }
         }

         if (!audMatched)
         {
            return new(TokenError.Create(TokenErrorCode.AudienceMismatch, "JWT audience does not contain expected audience."));
         }
      }

      if (!string.IsNullOrEmpty(opts.ExpectedSubject) && !string.Equals(sub, opts.ExpectedSubject, StringComparison.Ordinal))
      {
         return new(TokenError.Create(TokenErrorCode.SubjectMismatch, "JWT subject does not match expected subject."));
      }

      if (opts.RequireTokenId && string.IsNullOrWhiteSpace(jti))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidPayload, "JWT 'jti' claim is required."));
      }

      if (opts.CheckRevocation
         && _revocationProvider is not null
         && !string.IsNullOrEmpty(jti))
      {
         if (_revocationProvider.IsRevoked(jti.AsSpan()))
         {
            return new(TokenError.Revoked("JWT has been revoked."));
         }

         if (exp.HasValue)
         {
            var postRevNow = _timeProvider.GetUtcNow();

            if (postRevNow >= exp.Value && postRevNow - exp.Value >= skew)
            {
               return new(TokenError.Expired("JWT has expired."));
            }
         }
      }

      var scopeArr = scopes is { Count: > 0 } ? scopes.ToArray() : [];
      var requiredScopes = opts.RequiredScopes ?? [];

      if (requiredScopes.Length > 0 && !StrictJsonClaimsCodec.HasAllRequiredScopes(scopeArr, requiredScopes))
      {
         return new(TokenError.Create(TokenErrorCode.ScopeInsufficient, "JWT does not hold all required scopes."));
      }

      return new(new JwtValidationResult
      {
         Header = header,
         VerifiedKeyId = verifiedKeyId,
         Subject = sub,
         Issuer = iss,
         Audiences = audiences is { Count: > 0 } ? audiences.ToArray() : [],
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

   private static Result<JwtHeader, TokenError> ParseHeaderJson(ReadOnlySpan<byte> headerUtf8)
   {
      if (!StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(headerUtf8, maxDepth: 3))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header JSON is malformed or contains duplicate keys."));
      }

      string? algStr = null;
      string? kid = null;
      string? typ = null;
      string? cty = null;

      try
      {
         var reader = new Utf8JsonReader(headerUtf8);
         reader.Read();

         while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
         {
            var prop = reader.GetString()!;
            reader.Read();

            switch (prop)
            {
               case "alg":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT 'alg' header must be a string."));
                  }

                  algStr = reader.GetString();
                  break;

               case "kid":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT 'kid' header must be a string."));
                  }

                  kid = reader.GetString();

                  if (kid is not null && !IsValidHeaderKeyId(kid.AsSpan()))
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT 'kid' header exceeds maximum length or contains invalid characters."));
                  }

                  break;

               case "typ":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT 'typ' header must be a string."));
                  }

                  typ = reader.GetString();
                  break;

               case "cty":
                  if (reader.TokenType != JsonTokenType.String)
                  {
                     return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT 'cty' header must be a string."));
                  }

                  cty = reader.GetString();
                  break;

               case "crit":
                  return new(TokenError.Create(TokenErrorCode.InvalidHeader, "Unsupported critical JWT header extension ('crit')."));

               default:
                  reader.Skip();
                  break;
            }
         }
      }
      catch (Exception ex) when (ex is JsonException or InvalidOperationException)
      {
         return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header JSON is malformed."));
      }

      if (string.IsNullOrWhiteSpace(algStr))
      {
         return new(TokenError.Create(TokenErrorCode.InvalidHeader, "JWT header is missing 'alg'."));
      }

      if (string.Equals(algStr, "none", StringComparison.OrdinalIgnoreCase))
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "Unsigned JWT algorithm 'none' is unconditionally rejected."));
      }

      if (!TryParseAlgorithm(algStr, out var algorithm))
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "Unsupported JWT algorithm."));
      }

      return new(new JwtHeader(algorithm, kid, typ, cty));
   }

   private static void WriteHeaderJson(IBufferWriter<byte> output, JwtAlgorithm algorithm, string keyId, string? typ)
   {
      using var writer = new Utf8JsonWriter(output);
      writer.WriteStartObject();
      writer.WriteString("alg"u8, GetJwsAlgorithmName(algorithm));

      if (!string.IsNullOrEmpty(typ))
      {
         writer.WriteString("typ"u8, typ);
      }

      if (!string.IsNullOrEmpty(keyId))
      {
         writer.WriteString("kid"u8, keyId);
      }

      writer.WriteEndObject();
   }

   private static void WritePayloadJson(
      IBufferWriter<byte> output,
      JwtIssueRequest request,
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

      var audiences = request.Audiences ?? [];

      if (audiences.Length == 1)
      {
         writer.WriteString("aud"u8, audiences[0]);
      }
      else if (audiences.Length > 1)
      {
         writer.WriteStartArray("aud"u8);

         for (var i = 0; i < audiences.Length; i++)
         {
            writer.WriteStringValue(audiences[i]);
         }

         writer.WriteEndArray();
      }

      var issuedAtUnix = issuedAt.ToUnixTimeSeconds();
      var expiresAtUnix = expiresAt.ToUnixTimeSeconds();

      if (request.Lifetime > TimeSpan.Zero && expiresAtUnix <= issuedAtUnix && issuedAtUnix < DateTimeOffset.MaxValue.ToUnixTimeSeconds())
      {
         expiresAtUnix = issuedAtUnix + 1;
      }

      writer.WriteString("jti"u8, tokenId);
      writer.WriteNumber("iat"u8, issuedAtUnix);

      if (request.NotBeforeUtc.HasValue)
      {
         writer.WriteNumber("nbf"u8, request.NotBeforeUtc.Value.ToUnixTimeSeconds());
      }

      writer.WriteNumber("exp"u8, expiresAtUnix);

      if (request.AuthTimeUtc.HasValue)
      {
         writer.WriteNumber("auth_time"u8, request.AuthTimeUtc.Value.ToUnixTimeSeconds());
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

   private static bool TrySplitCompactJws(
      ReadOnlySpan<char> token,
      int maxTokenLength,
      out ReadOnlySpan<char> headerSegment,
      out ReadOnlySpan<char> payloadSegment,
      out ReadOnlySpan<char> signatureSegment,
      out ReadOnlySpan<char> signingInput,
      out TokenError error)
   {
      headerSegment = default;
      payloadSegment = default;
      signatureSegment = default;
      signingInput = default;
      error = default;

      if (token.IsEmpty)
      {
         error = TokenError.Malformed("JWT token is empty.");
         return false;
      }

      if (token.Length > maxTokenLength)
      {
         error = TokenError.Create(TokenErrorCode.PayloadTooLarge, "JWT exceeds maximum permitted character length.");
         return false;
      }

      var dot1 = token.IndexOf('.');

      if (dot1 <= 0)
      {
         error = TokenError.Malformed("JWT must contain three dot-separated segments.");
         return false;
      }

      var afterDot1 = token[(dot1 + 1)..];
      var relDot2 = afterDot1.IndexOf('.');

      if (relDot2 <= 0)
      {
         error = TokenError.Malformed("JWT must contain three dot-separated segments.");
         return false;
      }

      var dot2 = dot1 + 1 + relDot2;
      var sig = token[(dot2 + 1)..];

      if (sig.IsEmpty || sig.IndexOf('.') >= 0)
      {
         error = TokenError.Malformed("JWT must contain exactly three non-empty segments.");
         return false;
      }

      headerSegment = token[..dot1];
      payloadSegment = token[(dot1 + 1)..dot2];
      signatureSegment = sig;
      signingInput = token[..dot2];
      return true;
   }

   private static int ComputeHmac(
      JwtAlgorithm algorithm,
      ReadOnlySpan<byte> key,
      ReadOnlySpan<byte> data,
      Span<byte> destination)
      => algorithm switch
      {
         JwtAlgorithm.HS256 => HMACSHA256.HashData(key, data, destination),
         JwtAlgorithm.HS384 => HMACSHA384.HashData(key, data, destination),
         JwtAlgorithm.HS512 => HMACSHA512.HashData(key, data, destination),
         _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
      };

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

   private static bool IsValidHeaderType(ReadOnlySpan<char> typ)
   {
      if (typ.IsWhiteSpace() || typ.Length > 128)
      {
         return false;
      }

      for (var i = 0; i < typ.Length; i++)
      {
         if (char.IsControl(typ[i]))
         {
            return false;
         }
      }

      return !StrictJsonClaimsCodec.HasUnpairedSurrogates(typ);
   }

   private static bool IsValidHeaderKeyId(ReadOnlySpan<char> keyId)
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

   private static bool IsSymmetricAlgorithm(JwtAlgorithm algorithm)
      => algorithm is JwtAlgorithm.HS256 or JwtAlgorithm.HS384 or JwtAlgorithm.HS512;

   private static int GetMinimumHmacKeyLength(JwtAlgorithm algorithm)
      => algorithm switch
      {
         JwtAlgorithm.HS256 => 32,
         JwtAlgorithm.HS384 => 48,
         JwtAlgorithm.HS512 => 64,
         _ => 32
      };

   private static bool IsAsymmetricAlgorithmCompatible(AsymmetricKeyAlgorithm keyAlgorithm, JwtAlgorithm jwtAlgorithm)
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

   private static int GetSignatureBufferCapacity(JwtAlgorithm algorithm)
      => algorithm switch
      {
         JwtAlgorithm.HS256 or JwtAlgorithm.ES256 or JwtAlgorithm.EdDSA => 64,
         JwtAlgorithm.HS384 or JwtAlgorithm.ES384 => 96,
         JwtAlgorithm.HS512 => 64,
         JwtAlgorithm.ES512 => 132,
         JwtAlgorithm.MLDsa44 => 2420,
         JwtAlgorithm.MLDsa65 => 3309,
         JwtAlgorithm.MLDsa87 => 4627,
         _ => 1024
      };

   private static bool IsValidSignatureLengthForAlgorithm(JwtAlgorithm algorithm, int decodedLength)
      => algorithm switch
      {
         JwtAlgorithm.HS256 => decodedLength == 32,
         JwtAlgorithm.HS384 => decodedLength == 48,
         JwtAlgorithm.HS512 => decodedLength == 64,
         JwtAlgorithm.ES256 or JwtAlgorithm.EdDSA => decodedLength == 64,
         JwtAlgorithm.ES384 => decodedLength == 96,
         JwtAlgorithm.ES512 => decodedLength == 132,
         JwtAlgorithm.RS256 or JwtAlgorithm.RS384 or JwtAlgorithm.RS512
            or JwtAlgorithm.PS256 or JwtAlgorithm.PS384 or JwtAlgorithm.PS512 => decodedLength is >= 256 and <= 1024,
         JwtAlgorithm.MLDsa44 => decodedLength == 2420,
         JwtAlgorithm.MLDsa65 => decodedLength == 3309,
         JwtAlgorithm.MLDsa87 => decodedLength == 4627,
         _ => decodedLength is > 0 and <= MaxSignatureBytes
      };

   private static string GetJwsAlgorithmName(JwtAlgorithm algorithm)
      => algorithm switch
      {
         JwtAlgorithm.MLDsa44 => "ML-DSA-44",
         JwtAlgorithm.MLDsa65 => "ML-DSA-65",
         JwtAlgorithm.MLDsa87 => "ML-DSA-87",
         _ => algorithm.ToFastString()
      };

   private static bool IsAlgorithmAllowed(JwtAlgorithm algorithm, JwtAlgorithm[] allowList)
   {
      if (allowList is null || allowList.Length == 0)
      {
         return false;
      }

      for (var i = 0; i < allowList.Length; i++)
      {
         if (allowList[i] == algorithm)
         {
            return true;
         }
      }

      return false;
   }

   private static bool TryParseAlgorithm(string alg, out JwtAlgorithm algorithm)
   {
      switch (alg)
      {
         case "HS256":
            algorithm = JwtAlgorithm.HS256;
            return true;
         case "HS384":
            algorithm = JwtAlgorithm.HS384;
            return true;
         case "HS512":
            algorithm = JwtAlgorithm.HS512;
            return true;
         case "ES256":
            algorithm = JwtAlgorithm.ES256;
            return true;
         case "ES384":
            algorithm = JwtAlgorithm.ES384;
            return true;
         case "ES512":
            algorithm = JwtAlgorithm.ES512;
            return true;
         case "RS256":
            algorithm = JwtAlgorithm.RS256;
            return true;
         case "RS384":
            algorithm = JwtAlgorithm.RS384;
            return true;
         case "RS512":
            algorithm = JwtAlgorithm.RS512;
            return true;
         case "PS256":
            algorithm = JwtAlgorithm.PS256;
            return true;
         case "PS384":
            algorithm = JwtAlgorithm.PS384;
            return true;
         case "PS512":
            algorithm = JwtAlgorithm.PS512;
            return true;
         case "EdDSA":
            algorithm = JwtAlgorithm.EdDSA;
            return true;
         case "ML-DSA-44":
            algorithm = JwtAlgorithm.MLDsa44;
            return true;
         case "ML-DSA-65":
            algorithm = JwtAlgorithm.MLDsa65;
            return true;
         case "ML-DSA-87":
            algorithm = JwtAlgorithm.MLDsa87;
            return true;
         default:
            algorithm = default;
            return false;
      }
   }

   private void EmitAudit(
      DateTimeOffset now,
      TokenAuditAction action,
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
         TokenFormat.Jwt,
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
