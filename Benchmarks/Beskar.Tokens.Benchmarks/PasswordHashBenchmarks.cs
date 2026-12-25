using System.Security.Cryptography;
using System.Text;
using BenchmarkDotNet.Attributes;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Stores;

namespace Beskar.Tokens.Benchmarks;

/// <summary>
/// Latency and heap allocation benchmarks for RFC 9106 Argon2id password hashing and verification
/// (OWASP 2024+ interactive baseline: 19 MiB, 2 iterations, 1 lane) compared against legacy PBKDF2-SHA512.
/// </summary>
[MemoryDiagnoser]
public class PasswordHashBenchmarks
{
   private const string Password = "Beskar-Bench-Passphrase!2026";

   private InMemoryPasswordPepperProvider _peppers = null!;
   private Argon2idPasswordHasher _hasher = null!;
   private string _argon2idHash = string.Empty;
   private string _pbkdf2Sha512Hash = string.Empty;
   private byte[] _associatedData = [];

   /// <summary>Initializes password hasher, pepper provider, and pre-computed PHC hashes.</summary>
   [GlobalSetup]
   public void Setup()
   {
      _peppers = InMemoryPasswordPepperProvider.CreateRandom(32, "bench-pep");
      _hasher = new Argon2idPasswordHasher(_peppers, PasswordHasherOptions.OwaspInteractive);
      _associatedData = Encoding.UTF8.GetBytes("tenant-bench|user-1");

      _argon2idHash = _hasher.HashPassword(Password.AsSpan(), _associatedData).Success!;

      Span<byte> salt = stackalloc byte[16];
      RandomNumberGenerator.Fill(salt);
      Span<byte> derived = stackalloc byte[32];
      Rfc2898DeriveBytes.Pbkdf2(Password.AsSpan(), salt, derived, iterations: 210_000, HashAlgorithmName.SHA512);
      var saltB64 = Convert.ToBase64String(salt).TrimEnd('=');
      var hashB64 = Convert.ToBase64String(derived).TrimEnd('=');
      _pbkdf2Sha512Hash = $"$pbkdf2-sha512$i=210000${saltB64}${hashB64}";

      if (!Argon2idVerifyOwaspInteractive() || !Pbkdf2Sha512VerifyLegacy())
      {
         throw new InvalidOperationException("Password hash benchmark setup sanity check failed.");
      }
   }

   /// <summary>Disposes pepper key material after benchmarking.</summary>
   [GlobalCleanup]
   public void Cleanup()
   {
      _peppers.Dispose();
   }

   /// <summary>Verifies a legacy PBKDF2-SHA512 (210,000 iterations) PHC hash for migration comparison.</summary>
   [Benchmark(Baseline = true)]
   public bool Pbkdf2Sha512VerifyLegacy()
      => _hasher.VerifyPassword(Password.AsSpan(), _pbkdf2Sha512Hash.AsSpan()).IsValid;

   /// <summary>Verifies an OWASP interactive (19 MiB, 2 iterations, 1 lane) peppered Argon2id PHC hash.</summary>
   [Benchmark]
   public bool Argon2idVerifyOwaspInteractive()
      => _hasher.VerifyPassword(Password.AsSpan(), _argon2idHash.AsSpan(), _associatedData).IsValid;

   /// <summary>Hashes a password using OWASP interactive (19 MiB, 2 iterations, 1 lane) peppered Argon2id.</summary>
   [Benchmark]
   public bool Argon2idHashOwaspInteractive()
      => !_hasher.HashPassword(Password.AsSpan(), _associatedData).Failed;
}
