using System.Buffers;
using System.Buffers.Binary;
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

namespace Beskar.Tokens.ActionTokens;

/// <summary>
/// Issues, validates, and atomically consumes signed (HMAC-SHA256) or confidential (AES-256-GCM AEAD)
/// one-time action tokens for magic-link login, email verification, password reset, MFA challenges, and invites.
/// Cryptographically binds purpose, subject, target, and optional caller context to defeat cross-flow replay attacks.
/// </summary>
public sealed class ActionTokenService : IActionTokenService
{
   private const int MaxSymmetricKeyBytes = 128;
   private const int AesGcmNonceLength = 12;
   private const int AesGcmTagLength = 16;
   private const int AeadV2SaltLength = 24;
   private const int HmacLength = 32;
   private const byte WireModeSigned = 1;
   private const byte WireModeEncryptedV1 = 2;
   private const byte WireModeEncryptedV2 = 3;

   private readonly ISymmetricTokenKeyProvider _keyProvider;
   private readonly IOneTimeTokenConsumptionStore _consumptionStore;
   private readonly ITokenRevocationProvider? _revocationProvider;
   private readonly ITokenAuditSink _auditSink;
   private readonly TimeProvider _timeProvider;
   private readonly ActionTokenOptions _options;

   /// <summary>Initializes a new <see cref="ActionTokenService"/>.</summary>
   public ActionTokenService(
      ISymmetricTokenKeyProvider keyProvider,
      IOneTimeTokenConsumptionStore consumptionStore,
      ITokenRevocationProvider? revocationProvider = null,
      ITokenAuditSink? auditSink = null,
      TimeProvider? timeProvider = null,
      ActionTokenOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(keyProvider);
      ArgumentNullException.ThrowIfNull(consumptionStore);

      _keyProvider = keyProvider;
      _consumptionStore = consumptionStore;
      _revocationProvider = revocationProvider;
      _auditSink = auditSink ?? NullTokenAuditSink.Instance;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _options = options ?? new ActionTokenOptions();

      if (string.IsNullOrWhiteSpace(_options.Prefix) || _options.Prefix.IndexOf('.') >= 0 || ContainsInvalidHeaderChars(_options.Prefix.AsSpan()))
      {
         throw new ArgumentException("ActionTokenOptions.Prefix must be non-empty and cannot contain '.' or whitespace/control characters.", nameof(options));
      }

      if (_options.MaxLifetime <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "ActionTokenOptions.MaxLifetime must be positive.");
      }

      if (_options.MaxTokenLength <= 0)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "ActionTokenOptions.MaxTokenLength must be positive.");
      }
   }

   /// <inheritdoc />
   public Result<IssuedActionToken, TokenError> Issue(ActionTokenRequest request)
   {
      ArgumentNullException.ThrowIfNull(request);

      if (!request.Purpose.IsFastDefined())
      {
         return new(TokenError.InvalidArgument("Invalid ActionTokenPurpose."));
      }

      if (request.Purpose == ActionTokenPurpose.Custom && string.IsNullOrWhiteSpace(request.CustomPurpose))
      {
         return new(TokenError.InvalidArgument("CustomPurpose is required when Purpose is Custom."));
      }

      if (string.IsNullOrWhiteSpace(request.SubjectId))
      {
         return new(TokenError.InvalidArgument("SubjectId must not be empty."));
      }

      if (request.Lifetime <= TimeSpan.Zero || request.Lifetime > _options.MaxLifetime)
      {
         return new(TokenError.InvalidArgument("Action token lifetime must be positive and within MaxLifetime."));
      }

      var metadata = request.Metadata ?? [];

      if (HasReservedOrDuplicateMetadata(metadata))
      {
         return new(TokenError.InvalidArgument("Action token Metadata cannot contain duplicate names or reserved payload fields."));
      }

      if (!request.SingleUse && request.MaxUses < 1)
      {
         return new(TokenError.InvalidArgument("Action token MaxUses must be at least 1 when SingleUse is false."));
      }

      var effectiveMaxUses = request.SingleUse ? 1 : request.MaxUses;
      var now = _timeProvider.GetUtcNow();

      if (request.Lifetime > DateTimeOffset.MaxValue - now)
      {
         return new(TokenError.InvalidArgument("Action token lifetime exceeds maximum representable timestamp."));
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
            return new(TokenError.InvalidArgument("Action token TokenId cannot contain leading/trailing whitespace, control characters, or exceed 256 characters."));
         }

         tokenId = request.TokenId;
      }

      Span<byte> masterKeyBuf = stackalloc byte[MaxSymmetricKeyBytes];
      Span<byte> derivedKey = stackalloc byte[32];
      Span<byte> bindingHash = stackalloc byte[32];

      try
      {
         string keyId;
         int masterKeyLen;

         if (!string.IsNullOrWhiteSpace(request.KeyId))
         {
            var exp = _keyProvider.TryExportKey(request.KeyId.AsSpan(), masterKeyBuf, out masterKeyLen);

            if (exp.Failed)
            {
               return new(exp.Error);
            }

            keyId = request.KeyId;
         }
         else
         {
            var exp = _keyProvider.TryExportActiveKey(masterKeyBuf, out keyId, out masterKeyLen);

            if (exp.Failed)
            {
               return new(exp.Error);
            }
         }

         if (masterKeyLen < 32)
         {
            return new(TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "Action token signing/encryption requires at least a 32-byte key."));
         }

         if (string.IsNullOrWhiteSpace(keyId) || keyId.Length > 128 || keyId.IndexOf('.') >= 0 || ContainsInvalidHeaderChars(keyId.AsSpan()))
         {
            return new(TokenError.InvalidArgument("Action token KeyId must be 1..128 characters and cannot contain '.', whitespace, or control characters."));
         }

         var modeSegment = request.EncryptPayload ? "e2" : "s";
         var headerSegment = string.Create(CultureInfo.InvariantCulture, $"{_options.Prefix}.{modeSegment}.{keyId}");
         var headerByteCount = Encoding.UTF8.GetByteCount(headerSegment);
         using var headerOwner = SpanOwner<byte>.Allocate(headerByteCount);
         var headerUtf8 = headerOwner.Span;
         Encoding.UTF8.GetBytes(headerSegment, headerUtf8);

         var hasBinding = !string.IsNullOrEmpty(request.BindingContext);

         if (hasBinding)
         {
            ComputeBindingHash(masterKeyBuf[..masterKeyLen], headerUtf8, tokenId, request.BindingContext!, bindingHash);
         }

         using var payloadBuffer = new ZeroingPooledBufferWriter(256);
         WritePayloadJson(payloadBuffer, request, tokenId, now, expiresAt, effectiveMaxUses, hasBinding ? bindingHash : default);
         var payloadUtf8 = payloadBuffer.WrittenSpan;

         string tokenString;

         if (request.EncryptPayload)
         {
            Span<byte> salt = stackalloc byte[AeadV2SaltLength];
            Span<byte> keyAndNonce = stackalloc byte[32 + AesGcmNonceLength];
            Span<byte> tag = stackalloc byte[AesGcmTagLength];

            var rawLen = AeadV2SaltLength + payloadUtf8.Length + AesGcmTagLength;
            using var rawOwner = SpanOwner<byte>.Allocate(rawLen);
            var raw = rawOwner.Span;

            try
            {
               RandomNumberGenerator.Fill(salt);
               DeriveSaltedSubkey(masterKeyBuf[..masterKeyLen], "bsk-action-aead-v2"u8, headerUtf8, salt, keyAndNonce);

               salt.CopyTo(raw);
               var cipherSlice = raw.Slice(AeadV2SaltLength, payloadUtf8.Length);

               using var aesGcm = new AesGcm(keyAndNonce[..32], AesGcmTagLength);
               aesGcm.Encrypt(keyAndNonce[32..], payloadUtf8, cipherSlice, tag, associatedData: headerUtf8);
               tag.CopyTo(raw[(AeadV2SaltLength + payloadUtf8.Length)..]);

               tokenString = BuildWireToken(headerSegment, raw, mac: default);
            }
            finally
            {
               CryptographicOperations.ZeroMemory(salt);
               CryptographicOperations.ZeroMemory(keyAndNonce);
               CryptographicOperations.ZeroMemory(tag);
               CryptographicOperations.ZeroMemory(raw);
            }
         }
         else
         {
            DeriveSubkey(masterKeyBuf[..masterKeyLen], "bsk-action-hmac-v1"u8, headerUtf8, derivedKey);

            Span<byte> mac = stackalloc byte[HmacLength];
            var macInputLen = headerUtf8.Length + 1 + payloadUtf8.Length;
            using var macInputOwner = SpanOwner<byte>.Allocate(macInputLen);
            var macInput = macInputOwner.Span;

            try
            {
               headerUtf8.CopyTo(macInput);
               macInput[headerUtf8.Length] = (byte)'.';
               payloadUtf8.CopyTo(macInput[(headerUtf8.Length + 1)..]);

               HMACSHA256.HashData(derivedKey, macInput, mac);
               tokenString = BuildWireToken(headerSegment, payloadUtf8, mac);
            }
            finally
            {
               CryptographicOperations.ZeroMemory(mac);
               CryptographicOperations.ZeroMemory(macInput);
            }
         }

         if (tokenString.Length > _options.MaxTokenLength)
         {
            return new(TokenError.PayloadTooLarge("Issued action token exceeds configured MaxTokenLength."));
         }

         var payload = new ActionTokenPayload
         {
            TokenId = tokenId,
            Purpose = request.Purpose,
            CustomPurpose = request.CustomPurpose,
            SubjectId = request.SubjectId,
            TenantId = request.TenantId,
            Target = request.Target,
            IssuedAtUtc = now,
            ExpiresAtUtc = expiresAt,
            SingleUse = request.SingleUse,
            MaxUses = effectiveMaxUses,
            WasEncrypted = request.EncryptPayload,
            KeyId = keyId,
            Metadata = [.. metadata]
         };

         EmitAudit(now, TokenAuditAction.ActionTokenIssued, payload.SubjectId, payload.TenantId, payload.TokenId, keyId, succeeded: true);
         return new(new IssuedActionToken(tokenString, payload));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(masterKeyBuf);
         CryptographicOperations.ZeroMemory(derivedKey);
         CryptographicOperations.ZeroMemory(bindingHash);
      }
   }

   /// <inheritdoc />
   public Result<ActionTokenPayload, TokenError> Validate(
      ReadOnlySpan<char> token,
      ActionTokenVerificationRequest request)
   {
      ArgumentNullException.ThrowIfNull(request);

      if (!request.ExpectedPurpose.IsFastDefined())
      {
         return new(TokenError.InvalidArgument("Invalid ExpectedPurpose."));
      }

      var now = _timeProvider.GetUtcNow();

      if (token.IsEmpty || token.Length > _options.MaxTokenLength)
      {
         var err = token.IsEmpty
            ? TokenError.Malformed("Action token is empty.")
            : TokenError.Create(TokenErrorCode.PayloadTooLarge, "Action token exceeds maximum permitted length.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!TrySplitActionToken(token, out var wireMode, out var keyIdSpan, out var headerSpan, out var bodySegment, out var macSegment, out var splitError))
      {
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, null, succeeded: false, splitError.Code, splitError.Message);
         return new(splitError);
      }

      var isEncrypted = wireMode is WireModeEncryptedV1 or WireModeEncryptedV2;

      if (request.RequireEncrypted && !isEncrypted)
      {
         var err = TokenError.Create(TokenErrorCode.UnsupportedVersion, "Encrypted action token is required by verification policy.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, null, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var keyId = new string(keyIdSpan);

      Span<byte> masterKeyBuf = stackalloc byte[MaxSymmetricKeyBytes];
      Span<byte> derivedKey = stackalloc byte[32];

      try
      {
         var exp = _keyProvider.TryExportKey(keyIdSpan, masterKeyBuf, out var masterKeyLen);

         if (exp.Failed)
         {
            EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, exp.Error.Code, exp.Error.Message);
            return new(exp.Error);
         }

         if (masterKeyLen < 32)
         {
            var err = TokenError.Create(TokenErrorCode.KeyPurposeMismatch, "Action token key is shorter than 32 bytes.");
            EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         var headerByteCount = Encoding.UTF8.GetByteCount(headerSpan);
         using var headerOwner = SpanOwner<byte>.Allocate(headerByteCount);
         var headerUtf8 = headerOwner.Span;
         Encoding.UTF8.GetBytes(headerSpan, headerUtf8);

         if (!StrictBase64Url.TryGetExactDecodedLength(bodySegment.Length, out var bodyDecodedLen) || bodyDecodedLen <= 0)
         {
            var err = TokenError.Malformed("Action token body segment is invalid.");
            EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         using var bodyOwner = SpanOwner<byte>.Allocate(bodyDecodedLen);
         var bodyBytes = bodyOwner.Span;

         try
         {
            if (!StrictBase64Url.TryDecodeFromChars(bodySegment, bodyBytes, out var bodyWritten) || bodyWritten != bodyDecodedLen)
            {
               var err = TokenError.Malformed("Action token body is not canonical Base64Url.");
               EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
               return new(err);
            }

            if (wireMode == WireModeEncryptedV2)
            {
               if (bodyBytes.Length <= AeadV2SaltLength + AesGcmTagLength)
               {
                  var err = TokenError.Malformed("Encrypted action token payload is truncated.");
                  EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
                  return new(err);
               }

               var plainLen = bodyBytes.Length - AeadV2SaltLength - AesGcmTagLength;
               var salt = bodyBytes[..AeadV2SaltLength];
               var cipher = bodyBytes.Slice(AeadV2SaltLength, plainLen);
               var tag = bodyBytes[(AeadV2SaltLength + plainLen)..];

               Span<byte> keyAndNonce = stackalloc byte[32 + AesGcmNonceLength];
               using var plainOwner = SpanOwner<byte>.Allocate(plainLen);
               var plain = plainOwner.Span;

               try
               {
                  DeriveSaltedSubkey(masterKeyBuf[..masterKeyLen], "bsk-action-aead-v2"u8, headerUtf8, salt, keyAndNonce);
                  using var aesGcm = new AesGcm(keyAndNonce[..32], AesGcmTagLength);

                  try
                  {
                     aesGcm.Decrypt(keyAndNonce[32..], cipher, tag, plain, associatedData: headerUtf8);
                  }
                  catch (CryptographicException)
                  {
                     var err = TokenError.InvalidSignature("Encrypted action token authentication tag failed.");
                     EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
                     return new(err);
                  }

                  return ValidatePayloadAndConsume(plain, masterKeyBuf[..masterKeyLen], headerUtf8, isEncrypted: true, keyId, request, now);
               }
               finally
               {
                  CryptographicOperations.ZeroMemory(keyAndNonce);
                  CryptographicOperations.ZeroMemory(plain);
               }
            }

            if (wireMode == WireModeEncryptedV1)
            {
               if (bodyBytes.Length <= AesGcmNonceLength + AesGcmTagLength)
               {
                  var err = TokenError.Malformed("Encrypted action token payload is truncated.");
                  EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
                  return new(err);
               }

               DeriveSubkey(masterKeyBuf[..masterKeyLen], "bsk-action-aead-v1"u8, headerUtf8, derivedKey);

               var plainLen = bodyBytes.Length - AesGcmNonceLength - AesGcmTagLength;
               var nonce = bodyBytes[..AesGcmNonceLength];
               var cipher = bodyBytes.Slice(AesGcmNonceLength, plainLen);
               var tag = bodyBytes[(AesGcmNonceLength + plainLen)..];

               using var plainOwner = SpanOwner<byte>.Allocate(plainLen);
               var plain = plainOwner.Span;

               try
               {
                  using var aesGcm = new AesGcm(derivedKey, AesGcmTagLength);

                  try
                  {
                     aesGcm.Decrypt(nonce, cipher, tag, plain, associatedData: headerUtf8);
                  }
                  catch (CryptographicException)
                  {
                     var err = TokenError.InvalidSignature("Encrypted action token authentication tag failed.");
                     EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
                     return new(err);
                  }

                  return ValidatePayloadAndConsume(plain, masterKeyBuf[..masterKeyLen], headerUtf8, isEncrypted: true, keyId, request, now);
               }
               finally
               {
                  CryptographicOperations.ZeroMemory(plain);
               }
            }

            if (!StrictBase64Url.TryGetExactDecodedLength(macSegment.Length, out var macLen) || macLen != HmacLength)
            {
               var err = TokenError.InvalidSignature("Signed action token MAC length is invalid.");
               EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
               return new(err);
            }

            Span<byte> providedMac = stackalloc byte[HmacLength];
            Span<byte> expectedMac = stackalloc byte[HmacLength];

            try
            {
               if (!StrictBase64Url.TryDecodeFromChars(macSegment, providedMac, out var decodedMacLen) || decodedMacLen != HmacLength)
               {
                  var err = TokenError.InvalidSignature("Signed action token MAC is not canonical Base64Url.");
                  EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
                  return new(err);
               }

               DeriveSubkey(masterKeyBuf[..masterKeyLen], "bsk-action-hmac-v1"u8, headerUtf8, derivedKey);

               var macInputLen = headerUtf8.Length + 1 + bodyBytes.Length;
               using var macInputOwner = SpanOwner<byte>.Allocate(macInputLen);
               var macInput = macInputOwner.Span;

               try
               {
                  headerUtf8.CopyTo(macInput);
                  macInput[headerUtf8.Length] = (byte)'.';
                  bodyBytes.CopyTo(macInput[(headerUtf8.Length + 1)..]);
                  HMACSHA256.HashData(derivedKey, macInput, expectedMac);

                  if (!CryptographicOperations.FixedTimeEquals(expectedMac, providedMac))
                  {
                     var err = TokenError.InvalidSignature("Signed action token MAC verification failed.");
                     EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
                     return new(err);
                  }
               }
               finally
               {
                  CryptographicOperations.ZeroMemory(macInput);
               }

               return ValidatePayloadAndConsume(bodyBytes, masterKeyBuf[..masterKeyLen], headerUtf8, isEncrypted: false, keyId, request, now);
            }
            finally
            {
               CryptographicOperations.ZeroMemory(providedMac);
               CryptographicOperations.ZeroMemory(expectedMac);
            }
         }
         finally
         {
            CryptographicOperations.ZeroMemory(bodyBytes);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(masterKeyBuf);
         CryptographicOperations.ZeroMemory(derivedKey);
      }
   }

   /// <inheritdoc />
   public void Revoke(string tokenId, DateTimeOffset expiresAtUtc)
   {
      if (string.IsNullOrWhiteSpace(tokenId))
      {
         return;
      }

      if (_revocationProvider is null)
      {
         EmitAudit(
            _timeProvider.GetUtcNow(),
            TokenAuditAction.TokenRevoked,
            null,
            null,
            tokenId,
            null,
            succeeded: false,
            TokenErrorCode.InvalidArgument,
            "No ITokenRevocationProvider is configured.");
         throw new InvalidOperationException("Cannot revoke action tokens because no ITokenRevocationProvider is configured.");
      }

      _revocationProvider.Revoke(tokenId, expiresAtUtc);
      EmitAudit(_timeProvider.GetUtcNow(), TokenAuditAction.TokenRevoked, null, null, tokenId, null, succeeded: true);
   }

   private Result<ActionTokenPayload, TokenError> ValidatePayloadAndConsume(
      ReadOnlySpan<byte> payloadUtf8,
      ReadOnlySpan<byte> masterKey,
      ReadOnlySpan<byte> headerUtf8,
      bool isEncrypted,
      string keyId,
      ActionTokenVerificationRequest request,
      DateTimeOffset now)
   {
      if (!StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(payloadUtf8))
      {
         var err = TokenError.Create(TokenErrorCode.InvalidPayload, "Action token payload is malformed or contains duplicate keys.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      string? tokenId = null;
      ActionTokenPurpose purpose = default;
      var hasPurpose = false;
      string? customPurpose = null;
      string? subjectId = null;
      string? tenantId = null;
      string? target = null;
      long issuedTicks = 0;
      long expiresTicks = 0;
      var singleUse = true;
      var maxUses = 1;
      string? embeddedBindingB64 = null;
      List<TokenClaim>? metadata = null;

      try
      {
         var reader = new Utf8JsonReader(payloadUtf8);
         reader.Read();

         while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
         {
            var prop = reader.GetString()!;
            reader.Read();

            switch (prop)
            {
               case "jti":
                  tokenId = reader.GetString();
                  break;

               case "pur":
                  purpose = (ActionTokenPurpose)reader.GetByte();
                  hasPurpose = true;
                  break;

               case "cpur":
                  customPurpose = reader.GetString();
                  break;

               case "sub":
                  subjectId = reader.GetString();
                  break;

               case "tid":
                  tenantId = reader.GetString();
                  break;

               case "tgt":
                  target = reader.GetString();
                  break;

               case "iat":
                  issuedTicks = reader.GetInt64();
                  break;

               case "exp":
                  expiresTicks = reader.GetInt64();
                  break;

               case "su":
                  singleUse = reader.GetBoolean();
                  break;

               case "mu":
                  maxUses = reader.GetInt32();
                  break;

               case "bnd":
                  embeddedBindingB64 = reader.GetString();
                  break;

               default:
                  if (StrictJsonClaimsCodec.TryReadScalarClaim(ref reader, prop, out var claim))
                  {
                     metadata ??= new List<TokenClaim>(2);
                     metadata.Add(claim);
                  }

                  break;
            }
         }
      }
      catch (Exception)
      {
         var err = TokenError.Create(TokenErrorCode.InvalidPayload, "Action token payload schema is invalid.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, null, null, null, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!hasPurpose
         || !purpose.IsFastDefined()
         || string.IsNullOrWhiteSpace(tokenId)
         || string.IsNullOrWhiteSpace(subjectId)
         || issuedTicks < DateTimeOffset.MinValue.UtcTicks
         || issuedTicks > DateTimeOffset.MaxValue.UtcTicks
         || expiresTicks <= DateTimeOffset.MinValue.UtcTicks
         || expiresTicks > DateTimeOffset.MaxValue.UtcTicks
         || issuedTicks >= expiresTicks
         || maxUses <= 0
         || (singleUse && maxUses != 1))
      {
         var err = TokenError.Create(TokenErrorCode.InvalidPayload, "Action token payload is missing or has invalid fields.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var issuedAt = new DateTimeOffset(issuedTicks, TimeSpan.Zero);
      var expiresAt = new DateTimeOffset(expiresTicks, TimeSpan.Zero);

      if (now >= expiresAt)
      {
         var err = TokenError.Expired("Action token has expired.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (purpose != request.ExpectedPurpose)
      {
         var err = TokenError.Create(TokenErrorCode.PurposeMismatch, "Action token purpose does not match expected purpose.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (request.ExpectedPurpose == ActionTokenPurpose.Custom
         && !string.Equals(customPurpose, request.ExpectedCustomPurpose, StringComparison.Ordinal))
      {
         var err = TokenError.Create(TokenErrorCode.PurposeMismatch, "Action token custom purpose does not match expected custom purpose.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!string.IsNullOrEmpty(request.ExpectedSubjectId)
         && !string.Equals(subjectId, request.ExpectedSubjectId, StringComparison.Ordinal))
      {
         var err = TokenError.Create(TokenErrorCode.SubjectMismatch, "Action token subject does not match expected subject.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!string.IsNullOrEmpty(request.ExpectedTenantId)
         && !string.Equals(tenantId, request.ExpectedTenantId, StringComparison.Ordinal))
      {
         var err = TokenError.Create(TokenErrorCode.BindingMismatch, "Action token tenant does not match expected tenant.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!string.IsNullOrEmpty(request.ExpectedTarget)
         && !string.Equals(target, request.ExpectedTarget, StringComparison.OrdinalIgnoreCase))
      {
         var err = TokenError.Create(TokenErrorCode.BindingMismatch, "Action token target does not match expected target.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!string.IsNullOrEmpty(request.BindingContext) && string.IsNullOrEmpty(embeddedBindingB64))
      {
         var err = TokenError.Create(TokenErrorCode.BindingMismatch, "Action token is not bound to the expected caller context.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (!string.IsNullOrEmpty(embeddedBindingB64))
      {
         if (string.IsNullOrEmpty(request.BindingContext))
         {
            var err = TokenError.Create(TokenErrorCode.BindingMismatch, "Action token requires a matching caller binding context.");
            EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }

         Span<byte> embeddedBytes = stackalloc byte[32];
         Span<byte> expectedBytes = stackalloc byte[32];

         try
         {
            if (!StrictBase64Url.TryDecodeFromChars(embeddedBindingB64.AsSpan(), embeddedBytes, out var bLen) || bLen != 32)
            {
               var err = TokenError.Create(TokenErrorCode.BindingMismatch, "Embedded binding digest is malformed.");
               EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
               return new(err);
            }

            ComputeBindingHash(masterKey, headerUtf8, tokenId, request.BindingContext, expectedBytes);

            if (!CryptographicOperations.FixedTimeEquals(embeddedBytes, expectedBytes))
            {
               var err = TokenError.Create(TokenErrorCode.BindingMismatch, "Caller binding context does not match token binding.");
               EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
               return new(err);
            }
         }
         finally
         {
            CryptographicOperations.ZeroMemory(embeddedBytes);
            CryptographicOperations.ZeroMemory(expectedBytes);
         }
      }

      if (_revocationProvider is not null && _revocationProvider.IsRevoked(tokenId.AsSpan()))
      {
         var err = TokenError.Revoked("Action token has been revoked.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var postRevNow = _timeProvider.GetUtcNow();

      if (postRevNow >= expiresAt)
      {
         var err = TokenError.Expired("Action token has expired.");
         EmitAudit(postRevNow, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      if (request.Consume)
      {
         if (!_consumptionStore.TryConsume(tokenId, maxUses, expiresAt))
         {
            var err = TokenError.Create(TokenErrorCode.AlreadyConsumed, "Action token has already been consumed.");
            EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
            return new(err);
         }
      }
      else if (_consumptionStore.IsExhausted(tokenId, maxUses))
      {
         var err = TokenError.Create(TokenErrorCode.AlreadyConsumed, "Action token has already been consumed.");
         EmitAudit(now, TokenAuditAction.ActionTokenValidationFailed, subjectId, tenantId, tokenId, keyId, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      var payload = new ActionTokenPayload
      {
         TokenId = tokenId,
         Purpose = purpose,
         CustomPurpose = customPurpose,
         SubjectId = subjectId,
         TenantId = tenantId,
         Target = target,
         IssuedAtUtc = issuedAt,
         ExpiresAtUtc = expiresAt,
         SingleUse = singleUse,
         MaxUses = maxUses,
         WasEncrypted = isEncrypted,
         KeyId = keyId,
         Metadata = metadata is { Count: > 0 } ? metadata.ToArray() : []
      };

      EmitAudit(
         now,
         request.Consume ? TokenAuditAction.ActionTokenConsumed : TokenAuditAction.ActionTokenValidated,
         subjectId,
         tenantId,
         tokenId,
         keyId,
         succeeded: true);
      return new(payload);
   }

   private bool TrySplitActionToken(
      ReadOnlySpan<char> token,
      out byte wireMode,
      out ReadOnlySpan<char> keyId,
      out ReadOnlySpan<char> headerSpan,
      out ReadOnlySpan<char> bodySegment,
      out ReadOnlySpan<char> macSegment,
      out TokenError error)
   {
      wireMode = 0;
      keyId = default;
      headerSpan = default;
      bodySegment = default;
      macSegment = default;
      error = default;

      var prefix = _options.Prefix.AsSpan();

      if (!token.StartsWith(prefix, StringComparison.Ordinal) || token.Length <= prefix.Length + 4 || token[prefix.Length] != '.')
      {
         error = TokenError.Create(TokenErrorCode.PrefixMismatch, "Action token prefix does not match configured prefix.");
         return false;
      }

      var afterPrefix = token[(prefix.Length + 1)..];
      var modeDot = afterPrefix.IndexOf('.');

      if (modeDot <= 0)
      {
         error = TokenError.Malformed("Action token mode segment is invalid.");
         return false;
      }

      var modeSpan = afterPrefix[..modeDot];

      if (modeSpan.Equals("e2".AsSpan(), StringComparison.Ordinal))
      {
         wireMode = WireModeEncryptedV2;
      }
      else if (modeSpan.Equals("e".AsSpan(), StringComparison.Ordinal))
      {
         wireMode = WireModeEncryptedV1;
      }
      else if (modeSpan.Equals("s".AsSpan(), StringComparison.Ordinal))
      {
         wireMode = WireModeSigned;
      }
      else
      {
         error = TokenError.Malformed("Action token mode segment is invalid.");
         return false;
      }

      var afterMode = afterPrefix[(modeDot + 1)..];
      var keyDot = afterMode.IndexOf('.');

      if (keyDot <= 0)
      {
         error = TokenError.Malformed("Action token key identifier segment is missing.");
         return false;
      }

      keyId = afterMode[..keyDot];

      if (keyId.Length > 128 || ContainsInvalidHeaderChars(keyId))
      {
         error = TokenError.Malformed("Action token key identifier segment is invalid.");
         return false;
      }

      var headerEnd = prefix.Length + 1 + modeDot + 1 + keyDot;
      headerSpan = token[..headerEnd];
      var rest = token[(headerEnd + 1)..];

      if (wireMode is WireModeEncryptedV1 or WireModeEncryptedV2)
      {
         if (rest.IsEmpty || rest.IndexOf('.') >= 0)
         {
            error = TokenError.Malformed("Encrypted action token format is invalid.");
            return false;
         }

         bodySegment = rest;
         return true;
      }

      var macDot = rest.IndexOf('.');

      if (macDot <= 0 || macDot >= rest.Length - 1)
      {
         error = TokenError.Malformed("Signed action token must include payload and MAC segments.");
         return false;
      }

      bodySegment = rest[..macDot];
      macSegment = rest[(macDot + 1)..];

      if (macSegment.IndexOf('.') >= 0)
      {
         error = TokenError.Malformed("Signed action token has unexpected trailing segments.");
         return false;
      }

      return true;
   }

   private static void WritePayloadJson(
      IBufferWriter<byte> output,
      ActionTokenRequest request,
      string tokenId,
      DateTimeOffset issuedAt,
      DateTimeOffset expiresAt,
      int maxUses,
      ReadOnlySpan<byte> bindingHash)
   {
      using var writer = new Utf8JsonWriter(output);
      writer.WriteStartObject();
      writer.WriteString("jti"u8, tokenId);
      writer.WriteNumber("pur"u8, (byte)request.Purpose);

      if (!string.IsNullOrEmpty(request.CustomPurpose))
      {
         writer.WriteString("cpur"u8, request.CustomPurpose);
      }

      writer.WriteString("sub"u8, request.SubjectId);

      if (!string.IsNullOrEmpty(request.TenantId))
      {
         writer.WriteString("tid"u8, request.TenantId);
      }

      if (!string.IsNullOrEmpty(request.Target))
      {
         writer.WriteString("tgt"u8, request.Target);
      }

      writer.WriteNumber("iat"u8, issuedAt.UtcTicks);
      writer.WriteNumber("exp"u8, expiresAt.UtcTicks);
      writer.WriteBoolean("su"u8, request.SingleUse);
      writer.WriteNumber("mu"u8, maxUses);

      if (!bindingHash.IsEmpty)
      {
         Span<byte> b64 = stackalloc byte[44];
         var written = StrictBase64Url.EncodeToUtf8(bindingHash, b64);
         writer.WriteString("bnd"u8, b64[..written]);
      }

      var metadata = request.Metadata ?? [];

      if (metadata.Length > 0)
      {
         StrictJsonClaimsCodec.WriteCustomClaims(writer, metadata);
      }

      writer.WriteEndObject();
   }

   private static void DeriveSubkey(
      ReadOnlySpan<byte> masterKey,
      ReadOnlySpan<byte> domainSep,
      ReadOnlySpan<byte> headerUtf8,
      Span<byte> destination32)
      => DeriveSaltedSubkey(masterKey, domainSep, headerUtf8, salt: default, destination32);

   private static void DeriveSaltedSubkey(
      ReadOnlySpan<byte> masterKey,
      ReadOnlySpan<byte> domainSep,
      ReadOnlySpan<byte> headerUtf8,
      ReadOnlySpan<byte> salt,
      Span<byte> destination)
   {
      var infoLen = domainSep.Length + 1 + headerUtf8.Length;
      using var infoOwner = SpanOwner<byte>.Allocate(infoLen);
      var info = infoOwner.Span;
      domainSep.CopyTo(info);
      info[domainSep.Length] = (byte)':';
      headerUtf8.CopyTo(info[(domainSep.Length + 1)..]);
      HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, destination, salt: salt, info: info);
   }

   private static void ComputeBindingHash(
      ReadOnlySpan<byte> masterKey,
      ReadOnlySpan<byte> headerUtf8,
      string tokenId,
      string bindingContext,
      Span<byte> destination32)
   {
      Span<byte> bindingKey = stackalloc byte[32];
      var tidByteLen = Encoding.UTF8.GetByteCount(tokenId);
      var ctxByteLen = Encoding.UTF8.GetByteCount(bindingContext);
      using var bufOwner = SpanOwner<byte>.Allocate(11 + 4 + tidByteLen + 4 + ctxByteLen);
      var buf = bufOwner.Span;

      try
      {
         DeriveSubkey(masterKey, "bsk-action-bnd-v1"u8, headerUtf8, bindingKey);
         "bsk-bnd-v2:"u8.CopyTo(buf);
         var offset = 11;
         BinaryPrimitives.WriteInt32BigEndian(buf.Slice(offset, 4), tidByteLen);
         offset += 4;
         var tidWritten = Encoding.UTF8.GetBytes(tokenId, buf.Slice(offset, tidByteLen));
         offset += tidWritten;
         BinaryPrimitives.WriteInt32BigEndian(buf.Slice(offset, 4), ctxByteLen);
         offset += 4;
         var ctxWritten = Encoding.UTF8.GetBytes(bindingContext, buf.Slice(offset, ctxByteLen));
         offset += ctxWritten;
         HMACSHA256.HashData(bindingKey, buf[..offset], destination32);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(bindingKey);
         CryptographicOperations.ZeroMemory(buf);
      }
   }

   private static string BuildWireToken(string headerSegment, ReadOnlySpan<byte> bodyBytes, ReadOnlySpan<byte> mac)
   {
      var b64BodyLen = StrictBase64Url.GetEncodedLength(bodyBytes.Length);
      var b64MacLen = mac.IsEmpty ? 0 : StrictBase64Url.GetEncodedLength(mac.Length);
      var totalLen = headerSegment.Length + 1 + b64BodyLen + (mac.IsEmpty ? 0 : 1 + b64MacLen);

      using var charOwner = SpanOwner<char>.Allocate(totalLen);
      var dest = charOwner.Span;

      try
      {
         headerSegment.AsSpan().CopyTo(dest);
         var pos = headerSegment.Length;
         dest[pos++] = '.';
         pos += StrictBase64Url.EncodeToChars(bodyBytes, dest[pos..]);

         if (!mac.IsEmpty)
         {
            dest[pos++] = '.';
            pos += StrictBase64Url.EncodeToChars(mac, dest[pos..]);
         }

         return new string(dest[..pos]);
      }
      finally
      {
         dest.Clear();
      }
   }

   private static bool HasReservedOrDuplicateMetadata(ReadOnlySpan<TokenClaim> claims)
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

         if (name is "jti" or "pur" or "cpur" or "sub" or "tid" or "tgt" or "iat" or "exp" or "su" or "mu" or "bnd")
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

      return !StrictJsonClaimsCodec.HasUnpairedSurrogates(tokenId);
   }

   private static bool ContainsInvalidHeaderChars(ReadOnlySpan<char> span)
   {
      for (var i = 0; i < span.Length; i++)
      {
         if (char.IsControl(span[i]) || char.IsWhiteSpace(span[i]))
         {
            return true;
         }
      }

      return false;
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
         TokenFormat.ActionToken,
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
