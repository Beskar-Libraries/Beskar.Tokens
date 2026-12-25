using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Parsed RFC 7515 JWT protected header.
/// </summary>
public readonly record struct JwtHeader(
   JwtAlgorithm Algorithm,
   string? KeyId,
   string? Type,
   string? ContentType);
