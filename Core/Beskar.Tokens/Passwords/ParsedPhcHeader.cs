using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Passwords;

/// <summary>
/// Parsed algorithm metadata extracted from a PHC-formatted password hash string.
/// </summary>
internal readonly record struct ParsedPhcHeader(
   PasswordHashAlgorithm Algorithm,
   int Version,
   int MemorySizeKiB,
   int Iterations,
   int Parallelism,
   string? PepperKeyId);
