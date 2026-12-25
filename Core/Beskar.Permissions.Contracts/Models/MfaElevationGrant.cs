using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Represents an active server-side step-up MFA elevation grant (for example, a 30-minute sudo window)
/// scoped to a subject, tenant, optional session token, and authorization scope.
/// </summary>
public sealed record MfaElevationGrant(
   string SubjectId,
   string? TenantId,
   string? SessionId,
   PermissionScope Scope,
   DateTimeOffset VerifiedAtUtc,
   DateTimeOffset ExpiresAtUtc,
   string? Method = null);
