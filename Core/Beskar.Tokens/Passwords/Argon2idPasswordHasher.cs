using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Diagnostics;

namespace Beskar.Tokens.Passwords;

/// <summary>
/// Zero-dependency RFC 9106 Argon2id <see cref="IPasswordHasher"/> supporting versioned PHC strings,
/// rotatable server-side peppers bound via HKDF-SHA256 into Argon2 secret <c>K</c>, associated-data account binding <c>X</c>,
/// Unicode NFC normalization, DoS bounds, constant-time verification, legacy PBKDF2 migration, and automatic <c>NeedsRehash</c>.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher
{
   private static ReadOnlySpan<byte> PepperHkdfSalt => "beskar.tokens.argon2.pepper.v1"u8;
   private static ReadOnlySpan<byte> DummySalt => "BeskarDummySalt!"u8;

   private readonly IPasswordPepperProvider? _pepperProvider;
   private readonly PasswordHasherOptions _options;
   private readonly ITokenAuditSink _auditSink;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="Argon2idPasswordHasher"/>.</summary>
   public Argon2idPasswordHasher(
      IPasswordPepperProvider? pepperProvider = null,
      PasswordHasherOptions? options = null,
      ITokenAuditSink? auditSink = null,
      TimeProvider? timeProvider = null)
   {
      _pepperProvider = pepperProvider;
      _options = options ?? PasswordHasherOptions.OwaspInteractive;
      _auditSink = auditSink ?? NullTokenAuditSink.Instance;
      _timeProvider = timeProvider ?? TimeProvider.System;
      ValidateOptions(_options);
   }

   /// <inheritdoc />
   public Result<string, TokenError> HashPassword(
      ReadOnlySpan<char> password,
      ReadOnlySpan<byte> associatedData = default)
   {
      if (password.IsEmpty)
      {
         return new(TokenError.InvalidArgument("Password cannot be empty."));
      }

      if (!TryEncodePasswordUtf8(password, out var passwordRent, out var passwordLen, out var pwError))
      {
         return new(pwError);
      }

      Span<byte> salt = stackalloc byte[64];
      Span<byte> hash = stackalloc byte[64];
      Span<byte> rawPepper = stackalloc byte[64];
      Span<byte> derivedPepper = stackalloc byte[32];

      try
      {
         var saltSlice = salt[.._options.SaltLengthBytes];
         var hashSlice = hash[.._options.HashLengthBytes];
         RandomNumberGenerator.Fill(saltSlice);

         string? activePepperKeyId = null;
         var hasPepper = false;

         if (_options.UsePepper && _pepperProvider is not null)
         {
            var exportRes = _pepperProvider.TryExportActivePepper(rawPepper, out var exportedKeyId, out var keyBytes);

            if (exportRes.Failed)
            {
               return new(exportRes.Error);
            }

            if (keyBytes is < 16 or > 64)
            {
               return new(TokenError.InvalidArgument("Active pepper key length must be between 16 and 64 bytes."));
            }

            if (!InMemoryPasswordPepperProvider.IsValidPhcKeyId(exportedKeyId.AsSpan()))
            {
               return new(TokenError.InvalidArgument("Active pepper key identifier is not valid for PHC format."));
            }

            DeriveDomainSeparatedPepper(rawPepper[..keyBytes], exportedKeyId.AsSpan(), derivedPepper);
            activePepperKeyId = exportedKeyId;
            hasPepper = true;
         }

         Argon2.DeriveKey(
            Argon2Type.Argon2id,
            passwordRent.AsSpan(0, passwordLen),
            saltSlice,
            hasPepper ? derivedPepper : ReadOnlySpan<byte>.Empty,
            associatedData,
            _options.Iterations,
            _options.MemorySizeKiB,
            _options.DegreeOfParallelism,
            hashSlice);

         var encoded = PhcHashCodec.FormatArgon2id(
            _options.MemorySizeKiB,
            _options.Iterations,
            _options.DegreeOfParallelism,
            activePepperKeyId is null ? [] : activePepperKeyId.AsSpan(),
            saltSlice,
            hashSlice);

         return new(encoded);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(salt);
         CryptographicOperations.ZeroMemory(hash);
         CryptographicOperations.ZeroMemory(rawPepper);
         CryptographicOperations.ZeroMemory(derivedPepper);
         ZeroAndReturn(passwordRent, passwordLen);
      }
   }

   /// <inheritdoc />
   public PasswordVerificationResult VerifyPassword(
      ReadOnlySpan<char> password,
      ReadOnlySpan<char> encodedHash,
      ReadOnlySpan<byte> associatedData = default)
   {
      if (password.IsEmpty || encodedHash.IsEmpty)
      {
         var err = TokenError.InvalidArgument("Password and encoded hash are required.");
         EmitAudit(TokenAuditAction.PasswordVerificationFailed, keyId: null, succeeded: false, err.Code, "empty-input");
         return PasswordVerificationResult.Failed(err);
      }

      Span<byte> salt = stackalloc byte[64];
      Span<byte> expectedHash = stackalloc byte[64];
      Span<byte> actualHash = stackalloc byte[64];
      Span<byte> rawPepper = stackalloc byte[64];
      Span<byte> derivedPepper = stackalloc byte[32];
      byte[]? passwordRent = null;
      var passwordLen = 0;

      try
      {
         if (!PhcHashCodec.TryParse(encodedHash, salt, out var saltLen, expectedHash, out var hashLen, out var header))
         {
            var err = TokenError.Malformed("Encoded password hash is not a valid PHC string.");
            EmitAudit(TokenAuditAction.PasswordVerificationFailed, keyId: null, succeeded: false, err.Code, "malformed-phc");
            return PasswordVerificationResult.Failed(err);
         }

         if (!TryEncodePasswordUtf8(password, out passwordRent, out passwordLen, out var pwError))
         {
            EmitAudit(TokenAuditAction.PasswordVerificationFailed, header.PepperKeyId, succeeded: false, pwError.Code, "password-too-large");
            return PasswordVerificationResult.Failed(pwError, header.Algorithm, header.PepperKeyId);
         }

         if (header.Algorithm is PasswordHashAlgorithm.Pbkdf2Sha512 or PasswordHashAlgorithm.Pbkdf2Sha256)
         {
            var legacyRes = VerifyLegacyPbkdf2(
               header,
               passwordRent.AsSpan(0, passwordLen),
               salt[..saltLen],
               expectedHash[..hashLen],
               actualHash[..hashLen],
               associatedData);
            EmitAudit(
               legacyRes.IsValid ? TokenAuditAction.PasswordVerified : TokenAuditAction.PasswordVerificationFailed,
               keyId: null,
               legacyRes.IsValid,
               legacyRes.Error?.Code ?? TokenErrorCode.None,
               legacyRes.IsValid ? "legacy-pbkdf2-rehash-needed" : "legacy-pbkdf2-failed");
            return legacyRes;
         }

         if (header.Parallelism < 1
            || header.Parallelism > _options.MaxAllowedParallelism
            || header.Iterations < 1
            || header.Iterations > _options.MaxAllowedIterations
            || header.MemorySizeKiB < 8L * header.Parallelism
            || header.MemorySizeKiB > _options.MaxAllowedMemorySizeKiB)
         {
            var err = TokenError.PayloadTooLarge("Encoded Argon2 parameters exceed configured verification ceilings.");
            EmitAudit(TokenAuditAction.PasswordVerificationFailed, header.PepperKeyId, succeeded: false, err.Code, "cost-ceiling-exceeded");
            return PasswordVerificationResult.Failed(err, header.Algorithm, header.PepperKeyId);
         }

         var hasPepper = false;

         if (header.PepperKeyId is not null)
         {
            if (_pepperProvider is null)
            {
               var err = TokenError.KeyNotFound(header.PepperKeyId);
               EmitAudit(TokenAuditAction.PasswordVerificationFailed, header.PepperKeyId, succeeded: false, err.Code, "pepper-provider-missing");
               return PasswordVerificationResult.Failed(err, header.Algorithm, header.PepperKeyId);
            }

            var exportRes = _pepperProvider.TryExportPepper(header.PepperKeyId.AsSpan(), rawPepper, out var keyBytes);

            if (exportRes.Failed)
            {
               EmitAudit(TokenAuditAction.PasswordVerificationFailed, header.PepperKeyId, succeeded: false, exportRes.Error.Code, "pepper-export-failed");
               return PasswordVerificationResult.Failed(exportRes.Error, header.Algorithm, header.PepperKeyId);
            }

            if (keyBytes is < 16 or > 64)
            {
               var err = TokenError.InvalidArgument("Exported pepper key length must be between 16 and 64 bytes.");
               EmitAudit(TokenAuditAction.PasswordVerificationFailed, header.PepperKeyId, succeeded: false, err.Code, "pepper-length-invalid");
               return PasswordVerificationResult.Failed(err, header.Algorithm, header.PepperKeyId);
            }

            DeriveDomainSeparatedPepper(rawPepper[..keyBytes], header.PepperKeyId.AsSpan(), derivedPepper);
            hasPepper = true;
         }
         else if (_options.UsePepper && _pepperProvider is not null && !_options.AllowUnpepperedVerification)
         {
            var err = TokenError.InvalidSignature("Unpeppered password hashes are disallowed by policy.");
            EmitAudit(TokenAuditAction.PasswordVerificationFailed, keyId: null, succeeded: false, err.Code, "unpeppered-disallowed");
            return PasswordVerificationResult.Failed(err, header.Algorithm);
         }

         var argonType = header.Algorithm switch
         {
            PasswordHashAlgorithm.Argon2id => Argon2Type.Argon2id,
            PasswordHashAlgorithm.Argon2i => Argon2Type.Argon2i,
            PasswordHashAlgorithm.Argon2d => Argon2Type.Argon2d,
            _ => Argon2Type.Argon2id
         };

         Argon2.DeriveKey(
            argonType,
            passwordRent.AsSpan(0, passwordLen),
            salt[..saltLen],
            hasPepper ? derivedPepper : ReadOnlySpan<byte>.Empty,
            associatedData,
            header.Iterations,
            header.MemorySizeKiB,
            header.Parallelism,
            actualHash[..hashLen]);

         if (!CryptographicOperations.FixedTimeEquals(actualHash[..hashLen], expectedHash[..hashLen]))
         {
            var err = TokenError.InvalidSignature("Password verification failed.");
            EmitAudit(TokenAuditAction.PasswordVerificationFailed, header.PepperKeyId, succeeded: false, err.Code, "digest-mismatch");
            return PasswordVerificationResult.Failed(err, header.Algorithm, header.PepperKeyId);
         }

         var needsRehash = EvaluateNeedsRehash(header, saltLen, hashLen);
         EmitAudit(
            TokenAuditAction.PasswordVerified,
            header.PepperKeyId,
            succeeded: true,
            TokenErrorCode.None,
            needsRehash ? "rehash-needed" : null);
         return PasswordVerificationResult.Verified(header.Algorithm, needsRehash, header.PepperKeyId);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(salt);
         CryptographicOperations.ZeroMemory(expectedHash);
         CryptographicOperations.ZeroMemory(actualHash);
         CryptographicOperations.ZeroMemory(rawPepper);
         CryptographicOperations.ZeroMemory(derivedPepper);

         if (passwordRent is not null)
         {
            ZeroAndReturn(passwordRent, passwordLen);
         }
      }
   }

   /// <inheritdoc />
   public bool NeedsRehash(ReadOnlySpan<char> encodedHash)
   {
      Span<byte> salt = stackalloc byte[64];
      Span<byte> hash = stackalloc byte[64];

      try
      {
         if (!PhcHashCodec.TryParse(encodedHash, salt, out var saltLen, hash, out var hashLen, out var header))
         {
            return true;
         }

         return EvaluateNeedsRehash(header, saltLen, hashLen);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(salt);
         CryptographicOperations.ZeroMemory(hash);
      }
   }

   /// <inheritdoc />
   public void VerifyDummy(ReadOnlySpan<char> password)
   {
      if (password.IsEmpty)
      {
         return;
      }

      if (!TryEncodePasswordUtf8(password, out var passwordRent, out var passwordLen, out _))
      {
         return;
      }

      Span<byte> dummyHash = stackalloc byte[64];
      Span<byte> rawPepper = stackalloc byte[64];
      Span<byte> derivedPepper = stackalloc byte[32];

      try
      {
         var pwSpan = passwordRent.AsSpan(0, passwordLen);
         var hasPepper = false;

         if (_options.UsePepper && _pepperProvider is not null)
         {
            var exportRes = _pepperProvider.TryExportActivePepper(rawPepper, out var keyId, out var keyBytes);

            if (!exportRes.Failed
               && keyBytes is >= 16 and <= 64
               && InMemoryPasswordPepperProvider.IsValidPhcKeyId(keyId.AsSpan()))
            {
               DeriveDomainSeparatedPepper(rawPepper[..keyBytes], keyId.AsSpan(), derivedPepper);
               hasPepper = true;
            }
         }

         Argon2.DeriveKey(
            Argon2Type.Argon2id,
            pwSpan,
            DummySalt,
            hasPepper ? derivedPepper : ReadOnlySpan<byte>.Empty,
            [],
            _options.Iterations,
            _options.MemorySizeKiB,
            _options.DegreeOfParallelism,
            dummyHash[.._options.HashLengthBytes]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(dummyHash);
         CryptographicOperations.ZeroMemory(rawPepper);
         CryptographicOperations.ZeroMemory(derivedPepper);
         ZeroAndReturn(passwordRent, passwordLen);
      }
   }

   private PasswordVerificationResult VerifyLegacyPbkdf2(
      ParsedPhcHeader header,
      ReadOnlySpan<byte> passwordUtf8,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> expectedHash,
      Span<byte> actualHash,
      ReadOnlySpan<byte> associatedData)
   {
      if (!_options.AllowLegacyPbkdf2Verification)
      {
         return PasswordVerificationResult.Failed(
            new TokenError(TokenErrorCode.UnsupportedAlgorithm, "Legacy PBKDF2 verification is disabled."),
            header.Algorithm);
      }

      if (_options.UsePepper && _pepperProvider is not null && !_options.AllowUnpepperedVerification)
      {
         return PasswordVerificationResult.Failed(
            TokenError.InvalidSignature("Unpeppered legacy PBKDF2 password hashes are disallowed by policy."),
            header.Algorithm);
      }

      if (!associatedData.IsEmpty)
      {
         return PasswordVerificationResult.Failed(
            new TokenError(TokenErrorCode.UnsupportedAlgorithm, "Legacy PBKDF2 password hashes do not support associated data binding."),
            header.Algorithm);
      }

      if (header.Iterations < _options.MinAllowedPbkdf2Iterations)
      {
         return PasswordVerificationResult.Failed(
            TokenError.InvalidArgument("Legacy PBKDF2 iteration count is below the configured verification floor."),
            header.Algorithm);
      }

      if (header.Iterations > _options.MaxAllowedPbkdf2Iterations)
      {
         return PasswordVerificationResult.Failed(
            new TokenError(TokenErrorCode.PayloadTooLarge, "Legacy PBKDF2 iteration count exceeds verification ceiling."),
            header.Algorithm);
      }

      var hashAlg = header.Algorithm == PasswordHashAlgorithm.Pbkdf2Sha512
         ? HashAlgorithmName.SHA512
         : HashAlgorithmName.SHA256;

      Rfc2898DeriveBytes.Pbkdf2(passwordUtf8, salt, actualHash, header.Iterations, hashAlg);

      if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
      {
         return PasswordVerificationResult.Failed(
            new TokenError(TokenErrorCode.InvalidSignature, "Password verification failed."),
            header.Algorithm);
      }

      return PasswordVerificationResult.Verified(header.Algorithm, needsRehash: true);
   }

   private bool EvaluateNeedsRehash(ParsedPhcHeader header, int saltLength, int hashLength)
   {
      if (header.Algorithm != PasswordHashAlgorithm.Argon2id
         || header.Version != 19
         || header.MemorySizeKiB != _options.MemorySizeKiB
         || header.Iterations != _options.Iterations
         || header.Parallelism != _options.DegreeOfParallelism
         || saltLength != _options.SaltLengthBytes
         || hashLength != _options.HashLengthBytes)
      {
         return true;
      }

      if (_options.UsePepper && _pepperProvider is not null)
      {
         Span<byte> tempKey = stackalloc byte[64];

         try
         {
            var activeRes = _pepperProvider.TryExportActivePepper(tempKey, out var activeKeyId, out _);
            return activeRes.Failed || !string.Equals(header.PepperKeyId, activeKeyId, StringComparison.Ordinal);
         }
         finally
         {
            CryptographicOperations.ZeroMemory(tempKey);
         }
      }

      return header.PepperKeyId is not null;
   }

   private bool TryEncodePasswordUtf8(
      ReadOnlySpan<char> password,
      out byte[] rentedBuffer,
      out int byteLength,
      out TokenError error)
   {
      rentedBuffer = [];
      byteLength = 0;
      error = default;

      if (password.Length > _options.MaxPasswordLengthBytes * 2)
      {
         error = new TokenError(TokenErrorCode.PayloadTooLarge, "Password exceeds maximum permitted byte length.");
         return false;
      }

      if (HasUnpairedSurrogates(password))
      {
         error = TokenError.InvalidArgument("Password contains invalid Unicode surrogate sequences.");
         return false;
      }

      ReadOnlySpan<char> normalizedSpan = password;

      if (_options.NormalizeUnicode && !IsAsciiOnly(password))
      {
         try
         {
            normalizedSpan = new string(password).Normalize(NormalizationForm.FormC).AsSpan();
         }
         catch (ArgumentException)
         {
            error = TokenError.InvalidArgument("Password contains Unicode characters that cannot be normalized.");
            return false;
         }
      }

      var utf8Count = Encoding.UTF8.GetByteCount(normalizedSpan);

      if (utf8Count <= 0 || utf8Count > _options.MaxPasswordLengthBytes)
      {
         error = new TokenError(TokenErrorCode.PayloadTooLarge, "Password exceeds maximum permitted UTF-8 byte length.");
         return false;
      }

      var rented = ArrayPool<byte>.Shared.Rent(utf8Count);

      try
      {
         byteLength = Encoding.UTF8.GetBytes(normalizedSpan, rented);
         rentedBuffer = rented;
         return true;
      }
      catch
      {
         ZeroAndReturn(rented, utf8Count);
         throw;
      }
   }

   private static bool HasUnpairedSurrogates(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (char.IsHighSurrogate(ch))
         {
            if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
            {
               return true;
            }

            i++;
         }
         else if (char.IsLowSurrogate(ch))
         {
            return true;
         }
      }

      return false;
   }

   private static bool IsAsciiOnly(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         if (value[i] > 0x7F)
         {
            return false;
         }
      }

      return true;
   }

   private static void DeriveDomainSeparatedPepper(ReadOnlySpan<byte> rawPepper, ReadOnlySpan<char> keyId, Span<byte> destination)
   {
      Span<byte> infoBytes = stackalloc byte[64];

      try
      {
         var infoLen = Encoding.UTF8.GetBytes(keyId, infoBytes);
         HKDF.DeriveKey(HashAlgorithmName.SHA256, rawPepper, destination, PepperHkdfSalt, infoBytes[..infoLen]);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(infoBytes);
      }
   }

   private static void ZeroAndReturn(byte[] buffer, int usedLength)
   {
      if (buffer.Length == 0)
      {
         return;
      }

      CryptographicOperations.ZeroMemory(buffer.AsSpan(0, Math.Min(usedLength, buffer.Length)));
      ArrayPool<byte>.Shared.Return(buffer, clearArray: false);
   }

   private void EmitAudit(
      TokenAuditAction action,
      string? keyId,
      bool succeeded,
      TokenErrorCode errorCode,
      string? detail)
   {
      var evt = new TokenAuditEvent(
         _timeProvider.GetUtcNow(),
         action,
         TokenFormat.PasswordHash,
         SubjectId: null,
         TenantId: null,
         TokenId: null,
         KeyId: keyId,
         Succeeded: succeeded,
         ErrorCode: errorCode,
         Detail: detail);
      ShieldedAuditDispatcher.Emit(_auditSink, in evt);
   }

   private static void ValidateOptions(PasswordHasherOptions options)
   {
      var maxMemoryCap = Array.MaxLength / 128;

      if (options.MaxAllowedParallelism is < 1 or > 0x00FF_FFFF)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "MaxAllowedParallelism must be between 1 and 16,777,215.");
      }

      if (options.MaxAllowedIterations < 1)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "MaxAllowedIterations must be at least 1.");
      }

      if (options.MaxAllowedMemorySizeKiB < 8 || options.MaxAllowedMemorySizeKiB > maxMemoryCap)
      {
         throw new ArgumentOutOfRangeException(nameof(options), $"MaxAllowedMemorySizeKiB must be between 8 and {maxMemoryCap}.");
      }

      if (options.DegreeOfParallelism < 1 || options.DegreeOfParallelism > options.MaxAllowedParallelism)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "DegreeOfParallelism must be between 1 and MaxAllowedParallelism.");
      }

      if (options.Iterations < 1 || options.Iterations > options.MaxAllowedIterations)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "Iterations must be between 1 and MaxAllowedIterations.");
      }

      if (options.MemorySizeKiB < 8L * options.DegreeOfParallelism || options.MemorySizeKiB > options.MaxAllowedMemorySizeKiB)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "MemorySizeKiB must be between 8 * DegreeOfParallelism and MaxAllowedMemorySizeKiB.");
      }

      if (options.SaltLengthBytes is < 16 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "SaltLengthBytes must be between 16 and 64 bytes.");
      }

      if (options.HashLengthBytes is < 16 or > 64)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "HashLengthBytes must be between 16 and 64 bytes.");
      }

      if (options.MaxPasswordLengthBytes is < 32 or > 65_536)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "MaxPasswordLengthBytes must be between 32 and 65,536 bytes.");
      }

      if (options.MaxAllowedPbkdf2Iterations < 1_000)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "MaxAllowedPbkdf2Iterations must be at least 1,000.");
      }

      if (options.MinAllowedPbkdf2Iterations < 1 || options.MinAllowedPbkdf2Iterations > options.MaxAllowedPbkdf2Iterations)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "MinAllowedPbkdf2Iterations must be between 1 and MaxAllowedPbkdf2Iterations.");
      }
   }
}
