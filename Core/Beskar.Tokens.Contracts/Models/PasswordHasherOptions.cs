namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Configuration governing RFC 9106 Argon2id password hashing, verification DoS ceilings,
/// Unicode normalization, server-side pepper rotation, and legacy PBKDF2 migration.
/// </summary>
public sealed record PasswordHasherOptions
{
   /// <summary>Gets the OWASP 2024+ interactive baseline preset (19 MiB memory, 2 iterations, 1 lane).</summary>
   public static PasswordHasherOptions OwaspInteractive { get; } = new()
   {
      MemorySizeKiB = 19_456,
      Iterations = 2,
      DegreeOfParallelism = 1
   };

   /// <summary>Gets the high-security server preset (64 MiB memory, 3 iterations, 1 lane).</summary>
   public static PasswordHasherOptions OwaspHighSecurity { get; } = new()
   {
      MemorySizeKiB = 65_536,
      Iterations = 3,
      DegreeOfParallelism = 1
   };

   /// <summary>Gets a lightweight low-memory preset intended exclusively for fast deterministic unit tests.</summary>
   public static PasswordHasherOptions Testing { get; } = new()
   {
      MemorySizeKiB = 64,
      Iterations = 2,
      DegreeOfParallelism = 1
   };

   /// <summary>Gets or sets the Argon2id memory cost in KiB used when hashing new passwords. Defaults to 19,456 KiB (19 MiB).</summary>
   public int MemorySizeKiB { get; init; } = 19_456;

   /// <summary>Gets or sets the Argon2id time cost (passes) used when hashing new passwords. Defaults to 2.</summary>
   public int Iterations { get; init; } = 2;

   /// <summary>Gets or sets the Argon2id parallelism (lanes) used when hashing new passwords. Defaults to 1.</summary>
   public int DegreeOfParallelism { get; init; } = 1;

   /// <summary>Gets or sets the cryptographic random salt length in bytes. Defaults to 16 bytes (128 bits).</summary>
   public int SaltLengthBytes { get; init; } = 16;

   /// <summary>Gets or sets the derived hash output length in bytes. Defaults to 32 bytes (256 bits).</summary>
   public int HashLengthBytes { get; init; } = 32;

   /// <summary>Gets or sets the maximum UTF-8 byte length permitted for a password input to prevent CPU/memory DoS. Defaults to 1024 bytes.</summary>
   public int MaxPasswordLengthBytes { get; init; } = 1024;

   /// <summary>Gets or sets whether password inputs are normalized to Unicode Form C (NFC) prior to UTF-8 encoding. Defaults to <see langword="true"/>.</summary>
   public bool NormalizeUnicode { get; init; } = true;

   /// <summary>Gets or sets whether to apply the configured <c>IPasswordPepperProvider</c> secret key when hashing and verifying. Defaults to <see langword="true"/>.</summary>
   public bool UsePepper { get; init; } = true;

   /// <summary>
   /// Gets or sets whether legacy unpeppered hashes can still be verified (returning <c>SuccessRehashNeeded</c>)
   /// when a pepper provider is active. Defaults to <see langword="true"/>.
   /// </summary>
   public bool AllowUnpepperedVerification { get; init; } = true;

   /// <summary>
   /// Gets or sets whether legacy <c>$pbkdf2-sha512$</c> and <c>$pbkdf2-sha256$</c> PHC hashes can be verified
   /// (always returning <c>SuccessRehashNeeded</c>) to support explicit migrations to Argon2id. Defaults to <see langword="false"/>.
   /// </summary>
   public bool AllowLegacyPbkdf2Verification { get; init; }

   /// <summary>Gets or sets the minimum legacy PBKDF2 iteration count accepted when legacy PBKDF2 verification is enabled. Defaults to 10,000.</summary>
   public int MinAllowedPbkdf2Iterations { get; init; } = 10_000;

   /// <summary>Gets or sets the maximum Argon2 memory cost in KiB accepted during verification to prevent memory-exhaustion DoS. Defaults to 262,144 KiB (256 MiB).</summary>
   public int MaxAllowedMemorySizeKiB { get; init; } = 262_144;

   /// <summary>Gets or sets the maximum Argon2 iteration count accepted during verification. Defaults to 32.</summary>
   public int MaxAllowedIterations { get; init; } = 32;

   /// <summary>Gets or sets the maximum Argon2 parallelism lane count accepted during verification. Defaults to 8.</summary>
   public int MaxAllowedParallelism { get; init; } = 8;

   /// <summary>Gets or sets the maximum legacy PBKDF2 iteration count accepted during verification. Defaults to 2,000,000.</summary>
   public int MaxAllowedPbkdf2Iterations { get; init; } = 2_000_000;
}
