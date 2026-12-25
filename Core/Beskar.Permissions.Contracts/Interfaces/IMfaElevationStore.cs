using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Server-side step-up MFA elevation store tracking time-bounded sudo/elevation windows
/// without requiring clients to reissue or replace their existing session credential.
/// </summary>
public interface IMfaElevationStore
{
   /// <summary>
   /// Records or refreshes an active MFA elevation window for <paramref name="subjectId"/> lasting <paramref name="duration"/>.
   /// Pass <paramref name="sessionId"/> (such as the current token's <c>jti</c>) to restrict elevation strictly to that session.
   /// </summary>
   public ValueTask<MfaElevationGrant> GrantElevationAsync(
      string subjectId,
      TimeSpan duration,
      string? tenantId = null,
      string? sessionId = null,
      PermissionScope scope = default,
      string? method = null,
      CancellationToken ct = default);

   /// <summary>
   /// Returns the freshest active (unexpired) MFA elevation grant matching <paramref name="subjectId"/>,
   /// <paramref name="tenantId"/>, <paramref name="sessionId"/>, and <paramref name="scopeHierarchy"/>, or <see langword="null"/> if none is active.
   /// </summary>
   public ValueTask<MfaElevationGrant?> GetActiveElevationAsync(
      string subjectId,
      string? tenantId = null,
      string? sessionId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default);

   /// <summary>
   /// Immediately revokes matching MFA elevation grant(s) (for example, on "Exit sudo mode" or logout).
   /// </summary>
   public ValueTask<bool> RevokeElevationAsync(
      string subjectId,
      string? tenantId = null,
      string? sessionId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default);
}
