using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Diagnostics;

namespace Beskar.Tokens.Mfa;

/// <summary>
/// RFC 6238 TOTP, RFC 4226 HOTP, <c>otpauth://</c> URI enrollment, and single-use recovery code service.
/// Features zero-allocation code computation, full-window constant-time comparison, monotonic replay prevention,
/// brute-force lockout enforcement, and deterministic secret buffer zeroization.
/// </summary>
public sealed class TotpService : ITotpService
{
   private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
   private const int MaxOtpInputLength = 64;
   private const int MaxRecoveryCodeInputLength = 128;

   private readonly IMfaReplayStore? _replayStore;
   private readonly ISymmetricTokenKeyProvider? _recoveryPepperProvider;
   private readonly ITokenAuditSink _auditSink;
   private readonly TimeProvider _timeProvider;
   private readonly TotpOptions _defaultOptions;

   /// <summary>Initializes a new <see cref="TotpService"/>.</summary>
   public TotpService(
      IMfaReplayStore? replayStore = null,
      ISymmetricTokenKeyProvider? recoveryPepperProvider = null,
      ITokenAuditSink? auditSink = null,
      TimeProvider? timeProvider = null,
      TotpOptions? defaultOptions = null)
   {
      _replayStore = replayStore;
      _recoveryPepperProvider = recoveryPepperProvider;
      _auditSink = auditSink ?? NullTokenAuditSink.Instance;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _defaultOptions = defaultOptions ?? new TotpOptions();

      var validation = ValidateOptions(_defaultOptions);

      if (validation.Failed)
      {
         throw new ArgumentException(validation.Error.Message, nameof(defaultOptions));
      }
   }

   /// <inheritdoc />
   public Result<TotpEnrollment, TokenError> CreateEnrollment(
      string issuer,
      string accountName,
      TotpOptions? options = null)
   {
      var opts = options ?? _defaultOptions;
      var validation = ValidateOptions(opts);

      if (validation.Failed)
      {
         return new(validation.Error);
      }

      if (string.IsNullOrWhiteSpace(issuer) || ContainsControlOrColon(issuer.AsSpan()))
      {
         return new(TokenError.InvalidArgument("TOTP issuer must be non-empty and cannot contain colons or control characters."));
      }

      if (string.IsNullOrWhiteSpace(accountName) || ContainsControlChars(accountName.AsSpan()))
      {
         return new(TokenError.InvalidArgument("TOTP accountName must be non-empty and cannot contain control characters."));
      }

      var secretLen = Math.Clamp(opts.SecretByteLength, 16, 64);
      Span<byte> secret = stackalloc byte[secretLen];

      try
      {
         RandomNumberGenerator.Fill(secret);
         var base32 = Base32Codec.Encode(secret);
         var uri = BuildOtpAuthUri(issuer.Trim(), accountName.Trim(), base32, opts);

         EmitAudit(_timeProvider.GetUtcNow(), TokenAuditAction.TotpEnrolled, TokenFormat.Totp, accountName.Trim(), succeeded: true);
         return new(new TotpEnrollment(base32, uri, opts.Algorithm, opts.Digits, opts.PeriodSeconds));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(secret);
      }
   }

   /// <inheritdoc />
   public bool TryComputeHotp(
      ReadOnlySpan<byte> secret,
      long counter,
      Span<char> destination,
      out int charsWritten,
      TotpOptions? options = null)
   {
      charsWritten = 0;
      var opts = options ?? _defaultOptions;

      if (secret.IsEmpty || counter < 0 || (opts.Digits != 6 && opts.Digits != 8) || destination.Length < opts.Digits)
      {
         return false;
      }

      Span<byte> counterBytes = stackalloc byte[8];
      Span<byte> hmacBuf = stackalloc byte[64];

      try
      {
         BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

         var hmacLen = opts.Algorithm switch
         {
            TotpHashAlgorithm.Sha1 => HMACSHA1.HashData(secret, counterBytes, hmacBuf),
            TotpHashAlgorithm.Sha256 => HMACSHA256.HashData(secret, counterBytes, hmacBuf),
            TotpHashAlgorithm.Sha512 => HMACSHA512.HashData(secret, counterBytes, hmacBuf),
            _ => 0
         };

         if (hmacLen < 20)
         {
            return false;
         }

         var offset = hmacBuf[hmacLen - 1] & 0x0F;
         var binary = ((hmacBuf[offset] & 0x7F) << 24)
            | (hmacBuf[offset + 1] << 16)
            | (hmacBuf[offset + 2] << 8)
            | hmacBuf[offset + 3];

         var modulus = opts.Digits == 8 ? 100_000_000 : 1_000_000;
         var otp = binary % modulus;

         for (var i = opts.Digits - 1; i >= 0; i--)
         {
            destination[i] = (char)('0' + (otp % 10));
            otp /= 10;
         }

         charsWritten = opts.Digits;
         return true;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(hmacBuf);
      }
   }

   /// <inheritdoc />
   public bool TryComputeTotp(
      ReadOnlySpan<byte> secret,
      Span<char> destination,
      out int charsWritten,
      DateTimeOffset? timestampUtc = null,
      TotpOptions? options = null)
   {
      var opts = options ?? _defaultOptions;

      if (opts.PeriodSeconds <= 0)
      {
         charsWritten = 0;
         return false;
      }

      var ts = timestampUtc ?? _timeProvider.GetUtcNow();
      var timeStep = ComputeTimeStep(ts, opts.PeriodSeconds);
      return TryComputeHotp(secret, timeStep, destination, out charsWritten, opts);
   }

   /// <inheritdoc />
   public Result<TotpVerificationResult, TokenError> VerifyTotp(
      ReadOnlySpan<byte> secret,
      ReadOnlySpan<char> code,
      string? subjectKey = null,
      TotpOptions? options = null)
   {
      var opts = options ?? _defaultOptions;
      var validation = ValidateOptions(opts);

      if (validation.Failed)
      {
         return new(validation.Error);
      }

      if (secret.IsEmpty)
      {
         return new(TokenError.InvalidArgument("TOTP secret must not be empty."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!string.IsNullOrWhiteSpace(subjectKey)
         && _replayStore is not null
         && _replayStore.IsLockedOut(subjectKey, now, out _))
      {
         var err = TokenError.Create(TokenErrorCode.LockedOut, "MFA verification is temporarily locked out due to repeated failures.");
         EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.Totp, subjectKey, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      Span<char> normalizedChars = stackalloc char[8];

      if (!TryNormalizeDigits(code, opts.Digits, normalizedChars))
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalizedChars));
         var lockedOut = RecordFailureIfConfigured(subjectKey, opts, now);
         var err = lockedOut
            ? TokenError.Create(TokenErrorCode.LockedOut, "MFA verification locked out after exceeding maximum failed attempts.")
            : TokenError.Create(TokenErrorCode.InvalidCode, "TOTP code format is invalid.");
         EmitAudit(
            now,
            lockedOut ? TokenAuditAction.TotpLockedOut : TokenAuditAction.TotpVerificationFailed,
            TokenFormat.Totp,
            subjectKey,
            succeeded: false,
            err.Code,
            err.Message);
         return new(err);
      }

      Span<byte> candidateAscii = stackalloc byte[opts.Digits];
      Span<char> computedChars = stackalloc char[opts.Digits];
      Span<byte> computedAscii = stackalloc byte[opts.Digits];

      try
      {
         for (var i = 0; i < opts.Digits; i++)
         {
            candidateAscii[i] = (byte)normalizedChars[i];
         }

         var currentStep = ComputeTimeStep(now, opts.PeriodSeconds);
         var matched = false;
         long matchedStep = 0;
         var matchedOffset = 0;

         for (var offset = -opts.AllowedBackwardSteps; offset <= opts.AllowedForwardSteps; offset++)
         {
            var step = currentStep + offset;

            if (step < 0)
            {
               continue;
            }

            if (!TryComputeHotp(secret, step, computedChars, out _, opts))
            {
               continue;
            }

            for (var i = 0; i < opts.Digits; i++)
            {
               computedAscii[i] = (byte)computedChars[i];
            }

            var isEqual = CryptographicOperations.FixedTimeEquals(candidateAscii, computedAscii);

            if (isEqual)
            {
               matched = true;
               matchedStep = step;
               matchedOffset = offset;
            }
         }

         if (!matched)
         {
            var lockedOut = RecordFailureIfConfigured(subjectKey, opts, now);
            var err = lockedOut
               ? TokenError.Create(TokenErrorCode.LockedOut, "MFA verification locked out after exceeding maximum failed attempts.")
               : TokenError.Create(TokenErrorCode.InvalidCode, "TOTP verification code is invalid.");

            EmitAudit(
               now,
               lockedOut ? TokenAuditAction.TotpLockedOut : TokenAuditAction.TotpVerificationFailed,
               TokenFormat.Totp,
               subjectKey,
               succeeded: false,
               err.Code,
               err.Message);
            return new(err);
         }

         if (opts.EnforceReplayProtection && !string.IsNullOrWhiteSpace(subjectKey) && _replayStore is not null)
         {
            var replayRetention = TimeSpan.FromSeconds((long)opts.PeriodSeconds * (opts.AllowedBackwardSteps + opts.AllowedForwardSteps + 2));

            if (!_replayStore.TryConsumeTimeStep(subjectKey, matchedStep, now.Add(replayRetention)))
            {
               if (_replayStore.IsLockedOut(subjectKey, now, out _))
               {
                  var lockErr = TokenError.Create(TokenErrorCode.LockedOut, "MFA verification is temporarily locked out due to repeated failures.");
                  EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.Totp, subjectKey, succeeded: false, lockErr.Code, lockErr.Message);
                  return new(lockErr);
               }

               var err = TokenError.Create(TokenErrorCode.ReplayDetected, "TOTP code has already been used or belongs to an older time step.");
               EmitAudit(now, TokenAuditAction.TotpVerificationFailed, TokenFormat.Totp, subjectKey, succeeded: false, err.Code, err.Message);
               return new(err);
            }

            if (!_replayStore.TryResetFailuresIfNotLockedOut(subjectKey, now))
            {
               var lockErr = TokenError.Create(TokenErrorCode.LockedOut, "MFA verification is temporarily locked out due to repeated failures.");
               EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.Totp, subjectKey, succeeded: false, lockErr.Code, lockErr.Message);
               return new(lockErr);
            }
         }
         else if (!string.IsNullOrWhiteSpace(subjectKey) && _replayStore is not null)
         {
            if (!_replayStore.TryResetFailuresIfNotLockedOut(subjectKey, now))
            {
               var lockErr = TokenError.Create(TokenErrorCode.LockedOut, "MFA verification is temporarily locked out due to repeated failures.");
               EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.Totp, subjectKey, succeeded: false, lockErr.Code, lockErr.Message);
               return new(lockErr);
            }
         }

         EmitAudit(now, TokenAuditAction.TotpVerified, TokenFormat.Totp, subjectKey, succeeded: true);
         return new(new TotpVerificationResult(matchedStep, matchedOffset, now));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalizedChars));
         CryptographicOperations.ZeroMemory(candidateAscii);
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(computedChars));
         CryptographicOperations.ZeroMemory(computedAscii);
      }
   }

   /// <inheritdoc />
   public Result<TotpVerificationResult, TokenError> VerifyTotpBase32(
      ReadOnlySpan<char> secretBase32,
      ReadOnlySpan<char> code,
      string? subjectKey = null,
      TotpOptions? options = null)
   {
      if (secretBase32.IsEmpty || secretBase32.Length > 512)
      {
         return new(TokenError.InvalidArgument("Base32 TOTP secret is empty or oversized."));
      }

      Span<byte> decoded = stackalloc byte[128];

      try
      {
         if (!Base32Codec.TryDecode(secretBase32, decoded, out var bytesWritten) || bytesWritten == 0)
         {
            return new(TokenError.InvalidArgument("Base32 TOTP secret is malformed or exceeds 128 bytes."));
         }

         return VerifyTotp(decoded[..bytesWritten], code, subjectKey, options);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(decoded);
      }
   }

   /// <inheritdoc />
   public Result<long, TokenError> VerifyHotp(
      ReadOnlySpan<byte> secret,
      ReadOnlySpan<char> code,
      long expectedCounter,
      int lookAheadWindow = 5,
      string? subjectKey = null,
      TotpOptions? options = null)
   {
      var opts = options ?? _defaultOptions;
      var validation = ValidateOptions(opts);

      if (validation.Failed)
      {
         return new(validation.Error);
      }

      if (secret.IsEmpty)
      {
         return new(TokenError.InvalidArgument("HOTP secret must not be empty."));
      }

      if (expectedCounter < 0 || lookAheadWindow is < 0 or > 100 || expectedCounter > long.MaxValue - lookAheadWindow - 1)
      {
         return new(TokenError.InvalidArgument("HOTP counter or look-ahead window is out of range."));
      }

      var now = _timeProvider.GetUtcNow();

      if (!string.IsNullOrWhiteSpace(subjectKey)
         && _replayStore is not null
         && _replayStore.IsLockedOut(subjectKey, now, out _))
      {
         var err = TokenError.Create(TokenErrorCode.LockedOut, "MFA verification is temporarily locked out due to repeated failures.");
         EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.Hotp, subjectKey, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      Span<char> normalizedChars = stackalloc char[8];

      if (!TryNormalizeDigits(code, opts.Digits, normalizedChars))
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalizedChars));
         var lockedOut = RecordFailureIfConfigured(subjectKey, opts, now);
         var err = lockedOut
            ? TokenError.Create(TokenErrorCode.LockedOut, "MFA verification locked out after exceeding maximum failed attempts.")
            : TokenError.Create(TokenErrorCode.InvalidCode, "HOTP code format is invalid.");
         EmitAudit(
            now,
            lockedOut ? TokenAuditAction.TotpLockedOut : TokenAuditAction.TotpVerificationFailed,
            TokenFormat.Hotp,
            subjectKey,
            succeeded: false,
            err.Code,
            err.Message);
         return new(err);
      }

      Span<byte> candidateAscii = stackalloc byte[opts.Digits];
      Span<char> computedChars = stackalloc char[opts.Digits];
      Span<byte> computedAscii = stackalloc byte[opts.Digits];

      try
      {
         for (var i = 0; i < opts.Digits; i++)
         {
            candidateAscii[i] = (byte)normalizedChars[i];
         }

         var matched = false;
         var matchedCounter = -1L;

         for (var offset = 0; offset <= lookAheadWindow; offset++)
         {
            var counter = expectedCounter + offset;

            if (!TryComputeHotp(secret, counter, computedChars, out _, opts))
            {
               continue;
            }

            for (var i = 0; i < opts.Digits; i++)
            {
               computedAscii[i] = (byte)computedChars[i];
            }

            var isEqual = CryptographicOperations.FixedTimeEquals(candidateAscii, computedAscii);

            if (isEqual && !matched)
            {
               matched = true;
               matchedCounter = counter;
            }
         }

         if (!matched)
         {
            var lockedOut = RecordFailureIfConfigured(subjectKey, opts, now);
            var err = lockedOut
               ? TokenError.Create(TokenErrorCode.LockedOut, "MFA verification locked out after exceeding maximum failed attempts.")
               : TokenError.Create(TokenErrorCode.InvalidCode, "HOTP verification code is invalid.");
            EmitAudit(
               now,
               lockedOut ? TokenAuditAction.TotpLockedOut : TokenAuditAction.TotpVerificationFailed,
               TokenFormat.Hotp,
               subjectKey,
               succeeded: false,
               err.Code,
               err.Message);
            return new(err);
         }

         if (!string.IsNullOrWhiteSpace(subjectKey) && _replayStore is not null)
         {
            if (!_replayStore.TryResetFailuresIfNotLockedOut(subjectKey, now))
            {
               var lockErr = TokenError.Create(TokenErrorCode.LockedOut, "MFA verification is temporarily locked out due to repeated failures.");
               EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.Hotp, subjectKey, succeeded: false, lockErr.Code, lockErr.Message);
               return new(lockErr);
            }
         }

         EmitAudit(now, TokenAuditAction.TotpVerified, TokenFormat.Hotp, subjectKey, succeeded: true);
         return new(matchedCounter + 1);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalizedChars));
         CryptographicOperations.ZeroMemory(candidateAscii);
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(computedChars));
         CryptographicOperations.ZeroMemory(computedAscii);
      }
   }

   /// <inheritdoc />
   public Result<RecoveryCodeBatch, TokenError> GenerateRecoveryCodes(
      int count = 10,
      int segmentCount = 3,
      int segmentLength = 4)
   {
      if (count is < 1 or > 50)
      {
         return new(TokenError.InvalidArgument("Recovery code count must be between 1 and 50."));
      }

      if (segmentCount is < 2 or > 6 || segmentLength is < 3 or > 8)
      {
         return new(TokenError.InvalidArgument("Recovery code segment format is out of range."));
      }

      var plaintext = new string[count];
      var hashed = new HashedRecoveryCode[count];
      var totalRawChars = segmentCount * segmentLength;
      var formattedLen = totalRawChars + (segmentCount - 1);

      Span<char> rawChars = stackalloc char[totalRawChars];
      Span<char> formattedChars = stackalloc char[formattedLen];
      Span<byte> randomBytes = stackalloc byte[64];
      Span<byte> pepperBuf = stackalloc byte[128];
      var pepperLen = 0;
      string? pepperKeyId = null;

      try
      {
         if (_recoveryPepperProvider is not null)
         {
            var pepperRes = _recoveryPepperProvider.TryExportActiveKey(pepperBuf, out pepperKeyId, out pepperLen);

            if (pepperRes.Failed)
            {
               return new(pepperRes.Error);
            }

            if (string.IsNullOrWhiteSpace(pepperKeyId) || pepperLen is < 16 or > 128)
            {
               return new(TokenError.InvalidArgument("Recovery code pepper key must have a non-empty identifier and length between 16 and 128 bytes."));
            }
         }

         for (var i = 0; i < count; i++)
         {
            FillRandomRecoveryChars(rawChars, randomBytes);
            FormatSegmented(rawChars, segmentCount, segmentLength, formattedChars);

            var salt = new byte[16];
            RandomNumberGenerator.Fill(salt);
            var hash = new byte[32];
            ComputeRecoveryHash(pepperBuf[..pepperLen], salt, rawChars, hash);

            plaintext[i] = new string(formattedChars);
            hashed[i] = new HashedRecoveryCode(
               Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture),
               salt,
               hash,
               IsConsumed: false,
               ConsumedAtUtc: null,
               PepperKeyId: pepperKeyId);
         }

         EmitAudit(_timeProvider.GetUtcNow(), TokenAuditAction.RecoveryCodesGenerated, TokenFormat.RecoveryCode, null, succeeded: true);
         return new(new RecoveryCodeBatch(plaintext, hashed));
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rawChars));
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(formattedChars));
         CryptographicOperations.ZeroMemory(randomBytes);
         CryptographicOperations.ZeroMemory(pepperBuf);
      }
   }

   /// <inheritdoc />
   public Result<int, TokenError> VerifyRecoveryCode(
      ReadOnlySpan<char> candidateCode,
      ReadOnlySpan<HashedRecoveryCode> hashedCodes,
      string? subjectKey = null)
   {
      var now = _timeProvider.GetUtcNow();

      if (!string.IsNullOrWhiteSpace(subjectKey)
         && _replayStore is not null
         && _replayStore.IsLockedOut(subjectKey, now, out _))
      {
         var err = TokenError.Create(TokenErrorCode.LockedOut, "MFA recovery verification is temporarily locked out.");
         EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.RecoveryCode, subjectKey, succeeded: false, err.Code, err.Message);
         return new(err);
      }

      Span<char> normalized = stackalloc char[64];

      if (!TryNormalizeRecoveryCode(candidateCode, normalized, out var normLen))
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalized));
         var lockedOut = RecordFailureIfConfigured(subjectKey, _defaultOptions, now);
         var err = lockedOut
            ? TokenError.Create(TokenErrorCode.LockedOut, "MFA recovery verification locked out after exceeding maximum failed attempts.")
            : TokenError.Create(TokenErrorCode.InvalidCode, "Recovery code format is invalid.");
         EmitAudit(
            now,
            lockedOut ? TokenAuditAction.TotpLockedOut : TokenAuditAction.RecoveryCodeFailed,
            TokenFormat.RecoveryCode,
            subjectKey,
            succeeded: false,
            err.Code,
            err.Message);
         return new(err);
      }

      Span<byte> pepperBuf = stackalloc byte[128];
      Span<byte> candidateHash = stackalloc byte[32];
      var activePepperLen = 0;
      var hasActivePepper = false;
      string? loadedPepperKeyId = null;
      var loadedPepperLen = 0;

      try
      {
         var matchedIndex = -1;
         var matchedConsumed = false;
         var evaluatedCount = 0;
         TokenError? lastKeyError = null;

         for (var i = 0; i < hashedCodes.Length; i++)
         {
            var entry = hashedCodes[i];

            if (entry is null || entry.Hash is null || entry.Hash.Length != 32 || entry.Salt is null || entry.Salt.Length is < 8 or > 64)
            {
               continue;
            }

            var effectivePepperLen = 0;

            if (_recoveryPepperProvider is not null)
            {
               if (!string.IsNullOrEmpty(entry.PepperKeyId))
               {
                  if (!string.Equals(loadedPepperKeyId, entry.PepperKeyId, StringComparison.Ordinal))
                  {
                     var exp = _recoveryPepperProvider.TryExportKey(entry.PepperKeyId.AsSpan(), pepperBuf, out var exportedLen);

                     if (exp.Failed)
                     {
                        CryptographicOperations.ZeroMemory(pepperBuf);
                        loadedPepperKeyId = null;
                        loadedPepperLen = 0;
                        hasActivePepper = false;
                        activePepperLen = 0;
                        lastKeyError = exp.Error;
                        continue;
                     }

                     if (exportedLen is < 16 or > 128)
                     {
                        CryptographicOperations.ZeroMemory(pepperBuf);
                        loadedPepperKeyId = null;
                        loadedPepperLen = 0;
                        hasActivePepper = false;
                        activePepperLen = 0;
                        lastKeyError = TokenError.InvalidArgument("Recovery code pepper key length must be between 16 and 128 bytes.");
                        continue;
                     }

                     loadedPepperKeyId = entry.PepperKeyId;
                     loadedPepperLen = exportedLen;
                     hasActivePepper = false;
                     activePepperLen = 0;
                  }

                  effectivePepperLen = loadedPepperLen;
               }
               else
               {
                  if (!hasActivePepper || loadedPepperKeyId is not null)
                  {
                     var exp = _recoveryPepperProvider.TryExportActiveKey(pepperBuf, out _, out var exportedLen);

                     if (exp.Failed)
                     {
                        CryptographicOperations.ZeroMemory(pepperBuf);
                        loadedPepperKeyId = null;
                        loadedPepperLen = 0;
                        hasActivePepper = false;
                        activePepperLen = 0;
                        lastKeyError = exp.Error;
                        continue;
                     }

                     if (exportedLen is < 16 or > 128)
                     {
                        CryptographicOperations.ZeroMemory(pepperBuf);
                        loadedPepperKeyId = null;
                        loadedPepperLen = 0;
                        hasActivePepper = false;
                        activePepperLen = 0;
                        lastKeyError = TokenError.InvalidArgument("Recovery code pepper key length must be between 16 and 128 bytes.");
                        continue;
                     }

                     hasActivePepper = true;
                     activePepperLen = exportedLen;
                     loadedPepperKeyId = null;
                     loadedPepperLen = 0;
                  }

                  effectivePepperLen = activePepperLen;
               }
            }
            else if (!string.IsNullOrEmpty(entry.PepperKeyId))
            {
               lastKeyError = TokenError.KeyNotFound(entry.PepperKeyId);
               continue;
            }

            evaluatedCount++;
            ComputeRecoveryHash(pepperBuf[..effectivePepperLen], entry.Salt, normalized[..normLen], candidateHash);

            if (CryptographicOperations.FixedTimeEquals(candidateHash, entry.Hash))
            {
               if (entry.IsConsumed)
               {
                  matchedConsumed = true;
               }
               else if (matchedIndex < 0)
               {
                  matchedIndex = i;
               }
            }
         }

         if (matchedIndex >= 0)
         {
            if (!string.IsNullOrWhiteSpace(subjectKey) && _replayStore is not null)
            {
               if (!_replayStore.TryResetFailuresIfNotLockedOut(subjectKey, now))
               {
                  var lockErr = TokenError.Create(TokenErrorCode.LockedOut, "MFA recovery verification is temporarily locked out.");
                  EmitAudit(now, TokenAuditAction.TotpLockedOut, TokenFormat.RecoveryCode, subjectKey, succeeded: false, lockErr.Code, lockErr.Message);
                  return new(lockErr);
               }
            }

            EmitAudit(now, TokenAuditAction.RecoveryCodeConsumed, TokenFormat.RecoveryCode, subjectKey, succeeded: true);
            return new(matchedIndex);
         }

         if (matchedConsumed)
         {
            var lockedOutOnConsumed = RecordFailureIfConfigured(subjectKey, _defaultOptions, now);
            var err = lockedOutOnConsumed
               ? TokenError.Create(TokenErrorCode.LockedOut, "MFA recovery verification locked out after exceeding maximum failed attempts.")
               : TokenError.Create(TokenErrorCode.AlreadyConsumed, "Recovery code has already been used.");
            EmitAudit(
               now,
               lockedOutOnConsumed ? TokenAuditAction.TotpLockedOut : TokenAuditAction.RecoveryCodeFailed,
               TokenFormat.RecoveryCode,
               subjectKey,
               succeeded: false,
               err.Code,
               err.Message);
            return new(err);
         }

         if (evaluatedCount == 0 && lastKeyError.HasValue)
         {
            var keyErr = lastKeyError.Value;
            EmitAudit(now, TokenAuditAction.RecoveryCodeFailed, TokenFormat.RecoveryCode, subjectKey, succeeded: false, keyErr.Code, keyErr.Message);
            return new(keyErr);
         }

         var lockedOutOnMismatch = RecordFailureIfConfigured(subjectKey, _defaultOptions, now);
         var invalidErr = lockedOutOnMismatch
            ? TokenError.Create(TokenErrorCode.LockedOut, "MFA recovery verification locked out after exceeding maximum failed attempts.")
            : TokenError.Create(TokenErrorCode.InvalidCode, "Recovery code is invalid.");
         EmitAudit(
            now,
            lockedOutOnMismatch ? TokenAuditAction.TotpLockedOut : TokenAuditAction.RecoveryCodeFailed,
            TokenFormat.RecoveryCode,
            subjectKey,
            succeeded: false,
            invalidErr.Code,
            invalidErr.Message);
         return new(invalidErr);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalized));
         CryptographicOperations.ZeroMemory(pepperBuf);
         CryptographicOperations.ZeroMemory(candidateHash);
      }
   }

   /// <summary>Builds a standards-compliant <c>otpauth://totp/...</c> provisioning URI.</summary>
   public static string BuildOtpAuthUri(string issuer, string accountName, string secretBase32, TotpOptions? options = null)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
      ArgumentException.ThrowIfNullOrWhiteSpace(accountName);
      ArgumentException.ThrowIfNullOrWhiteSpace(secretBase32);

      if (ContainsControlOrColon(issuer.AsSpan()))
      {
         throw new ArgumentException("TOTP issuer cannot contain colons or control characters.", nameof(issuer));
      }

      if (ContainsControlChars(accountName.AsSpan()))
      {
         throw new ArgumentException("TOTP accountName cannot contain control characters.", nameof(accountName));
      }

      var opts = options ?? new TotpOptions();
      var validation = ValidateOptions(opts);

      if (validation.Failed)
      {
         throw new ArgumentException(validation.Error.Message, nameof(options));
      }

      var trimmedSecret = secretBase32.Trim();

      if (trimmedSecret.Length is 0 or > 208)
      {
         throw new ArgumentException("Base32 TOTP secret is empty or oversized.", nameof(secretBase32));
      }

      Span<byte> scratch = stackalloc byte[128];
      string canonicalSecret;

      try
      {
         if (!Base32Codec.TryDecode(trimmedSecret.AsSpan(), scratch, out var decodedLen, allowSeparators: false) || decodedLen == 0)
         {
            throw new ArgumentException("TOTP secret must be valid RFC 4648 Base32.", nameof(secretBase32));
         }

         canonicalSecret = Base32Codec.Encode(scratch[..decodedLen]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(scratch);
      }

      var algLabel = opts.Algorithm switch
      {
         TotpHashAlgorithm.Sha1 => "SHA1",
         TotpHashAlgorithm.Sha256 => "SHA256",
         TotpHashAlgorithm.Sha512 => "SHA512",
         _ => "SHA1"
      };

      var escapedIssuer = Uri.EscapeDataString(issuer.Trim());
      var escapedAccount = Uri.EscapeDataString(accountName.Trim());

      return string.Create(
         CultureInfo.InvariantCulture,
         $"otpauth://totp/{escapedIssuer}:{escapedAccount}?secret={canonicalSecret}&issuer={escapedIssuer}&algorithm={algLabel}&digits={opts.Digits}&period={opts.PeriodSeconds}");
   }

   private static long ComputeTimeStep(DateTimeOffset timestampUtc, int periodSeconds)
   {
      var unixSeconds = timestampUtc.ToUnixTimeSeconds();
      var step = Math.DivRem(unixSeconds, periodSeconds, out var rem);

      if (unixSeconds < 0 && rem != 0)
      {
         step--;
      }

      return step;
   }

   private bool RecordFailureIfConfigured(string? subjectKey, TotpOptions opts, DateTimeOffset now)
   {
      if (string.IsNullOrWhiteSpace(subjectKey) || _replayStore is null)
      {
         return false;
      }

      return _replayStore.RecordFailure(subjectKey, opts.MaxFailedAttempts, opts.LockoutDuration, now);
   }

   private static VoidResult<TokenError> ValidateOptions(TotpOptions opts)
   {
      if (opts.Digits != 6 && opts.Digits != 8)
      {
         return new(TokenError.InvalidArgument("TOTP Digits must be 6 or 8."));
      }

      if (opts.PeriodSeconds is < 5 or > 300)
      {
         return new(TokenError.InvalidArgument("TOTP PeriodSeconds must be between 5 and 300."));
      }

      if (opts.AllowedBackwardSteps is < 0 or > 10 || opts.AllowedForwardSteps is < 0 or > 10)
      {
         return new(TokenError.InvalidArgument("TOTP clock-drift step tolerance must be between 0 and 10."));
      }

      if (!opts.Algorithm.IsFastDefined())
      {
         return new(TokenError.Create(TokenErrorCode.UnsupportedAlgorithm, "Unsupported TOTP HMAC algorithm."));
      }

      if (opts.MaxFailedAttempts < 0)
      {
         return new(TokenError.InvalidArgument("TOTP MaxFailedAttempts cannot be negative."));
      }

      if (opts.LockoutDuration < TimeSpan.Zero)
      {
         return new(TokenError.InvalidArgument("TOTP LockoutDuration cannot be negative."));
      }

      return new();
   }

   private static bool TryNormalizeDigits(ReadOnlySpan<char> input, int expectedDigits, Span<char> destination)
   {
      if (input.IsEmpty || input.Length > MaxOtpInputLength)
      {
         return false;
      }

      var written = 0;

      for (var i = 0; i < input.Length; i++)
      {
         var ch = input[i];

         if (ch == ' ' || ch == '-')
         {
            continue;
         }

         if ((uint)(ch - '0') > 9u)
         {
            return false;
         }

         if (written >= expectedDigits)
         {
            return false;
         }

         destination[written++] = ch;
      }

      return written == expectedDigits;
   }

   private static bool TryNormalizeRecoveryCode(ReadOnlySpan<char> input, Span<char> destination, out int written)
   {
      written = 0;

      if (input.IsEmpty || input.Length > MaxRecoveryCodeInputLength)
      {
         return false;
      }

      for (var i = 0; i < input.Length; i++)
      {
         var ch = input[i];

         if (ch == ' ' || ch == '-')
         {
            continue;
         }

         var upper = char.ToUpperInvariant(ch);

         if (RecoveryAlphabet.IndexOf(upper) < 0 || written >= destination.Length)
         {
            written = 0;
            return false;
         }

         destination[written++] = upper;
      }

      return written >= 6;
   }

   private static void FillRandomRecoveryChars(Span<char> destination, Span<byte> randomBuf)
   {
      var written = 0;

      while (written < destination.Length)
      {
         RandomNumberGenerator.Fill(randomBuf);

         for (var i = 0; i < randomBuf.Length && written < destination.Length; i++)
         {
            destination[written++] = RecoveryAlphabet[randomBuf[i] & 31];
         }
      }
   }

   private static void FormatSegmented(ReadOnlySpan<char> raw, int segmentCount, int segmentLength, Span<char> destination)
   {
      var outIdx = 0;

      for (var seg = 0; seg < segmentCount; seg++)
      {
         if (seg > 0)
         {
            destination[outIdx++] = '-';
         }

         raw.Slice(seg * segmentLength, segmentLength).CopyTo(destination[outIdx..]);
         outIdx += segmentLength;
      }
   }

   private static void ComputeRecoveryHash(
      ReadOnlySpan<byte> pepper,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<char> normalizedCode,
      Span<byte> destination32)
   {
      Span<byte> input = stackalloc byte[12 + salt.Length + normalizedCode.Length];

      try
      {
         "bsk-rec-v1:"u8.CopyTo(input);
         salt.CopyTo(input[11..]);
         input[11 + salt.Length] = (byte)':';
         Encoding.ASCII.GetBytes(normalizedCode, input[(12 + salt.Length)..]);

         if (pepper.IsEmpty)
         {
            SHA256.HashData(input, destination32);
         }
         else
         {
            HMACSHA256.HashData(pepper, input, destination32);
         }
      }
      finally
      {
         CryptographicOperations.ZeroMemory(input);
      }
   }

   private static bool ContainsControlOrColon(ReadOnlySpan<char> span)
   {
      for (var i = 0; i < span.Length; i++)
      {
         if (span[i] == ':' || char.IsControl(span[i]))
         {
            return true;
         }
      }

      return false;
   }

   private static bool ContainsControlChars(ReadOnlySpan<char> span)
   {
      for (var i = 0; i < span.Length; i++)
      {
         if (char.IsControl(span[i]))
         {
            return true;
         }
      }

      return false;
   }

   private void EmitAudit(
      DateTimeOffset now,
      TokenAuditAction action,
      TokenFormat format,
      string? subjectId,
      bool succeeded,
      TokenErrorCode errorCode = TokenErrorCode.None,
      string? detail = null)
   {
      var evt = new TokenAuditEvent(
         now,
         action,
         format,
         subjectId,
         null,
         null,
         null,
         succeeded,
         errorCode,
         detail);

      ShieldedAuditDispatcher.Emit(_auditSink, in evt);
   }
}
