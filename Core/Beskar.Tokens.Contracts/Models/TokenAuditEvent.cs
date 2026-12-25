using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Non-sensitive security audit event emitted by <c>Beskar.Tokens</c> services.
/// Never carries raw API key secrets, JWT signatures, TOTP codes, or plaintext action tokens.
/// </summary>
public readonly record struct TokenAuditEvent(
   DateTimeOffset TimestampUtc,
   TokenAuditAction Action,
   TokenFormat Format,
   string? SubjectId,
   string? TenantId,
   string? TokenId,
   string? KeyId,
   bool Succeeded,
   TokenErrorCode ErrorCode = TokenErrorCode.None,
   string? Detail = null);
