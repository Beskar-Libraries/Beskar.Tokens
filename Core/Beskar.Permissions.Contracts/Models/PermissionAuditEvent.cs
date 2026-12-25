using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Non-sensitive security audit event emitted by permission evaluation checks.
/// </summary>
public readonly record struct PermissionAuditEvent(
   DateTimeOffset TimestampUtc,
   string? SubjectId,
   string? TenantId,
   string? Resource,
   string? Action,
   bool IsAllowed,
   PermissionDenyReason DenyReason,
   string RequiredScopes,
   string MissingScopes);
