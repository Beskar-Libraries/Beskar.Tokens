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
   string? Method = null)
{
   /// <summary>Returns <see langword="true"/> when this elevation grant is unexpired and matches the caller's subject, tenant, session, and scope hierarchy.</summary>
   public bool IsApplicableTo(
      string subjectId,
      string? tenantId,
      string? sessionId,
      ReadOnlySpan<PermissionScope> scopeHierarchy,
      DateTimeOffset nowUtc)
   {
      if (ExpiresAtUtc <= VerifiedAtUtc || ExpiresAtUtc <= nowUtc)
      {
         return false;
      }

      if (!string.Equals(SubjectId, subjectId, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.Equals(TenantId ?? string.Empty, tenantId ?? string.Empty, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(SessionId)
         && !string.Equals(SessionId, sessionId ?? string.Empty, StringComparison.Ordinal))
      {
         return false;
      }

      if (Scope.IsGlobal)
      {
         return true;
      }

      for (var i = 0; i < scopeHierarchy.Length; i++)
      {
         if (string.Equals(Scope.Value, scopeHierarchy[i].Value, StringComparison.Ordinal))
         {
            return true;
         }
      }

      return false;
   }
}
