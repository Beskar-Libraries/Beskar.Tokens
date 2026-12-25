using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Domain-agnostic store managing teams, nested groups, project groups, user memberships, and scoped role assignments.
/// Shared across all modular <c>[PermissionSet]</c> domains so joining a team or project group consistently updates
/// effective roles across every resource catalog.
/// </summary>
public interface IPermissionMembershipStore
{
   /// <summary>Creates or updates a team or group definition, optionally nested under <paramref name="parentGroupId"/>.</summary>
   public ValueTask UpsertGroupAsync(
      string groupId,
      string displayName,
      string? tenantId = null,
      PermissionScope scope = default,
      string? parentGroupId = null,
      CancellationToken ct = default);

   /// <summary>Deletes a group and all memberships and role assignments referencing it.</summary>
   public ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default);

   /// <summary>Retrieves metadata for a specific group, or <see langword="null"/> if not found.</summary>
   public ValueTask<PermissionGroupInfo?> GetGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default);

   /// <summary>Lists all groups within <paramref name="tenantId"/>, optionally filtered to a specific <paramref name="scope"/>.</summary>
   public ValueTask<IReadOnlyList<PermissionGroupInfo>> ListGroupsAsync(
      string? tenantId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default);

   /// <summary>Adds <paramref name="subjectId"/> to <paramref name="groupId"/> with an optional expiration timestamp.</summary>
   public ValueTask AddMemberToGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default);

   /// <summary>Removes <paramref name="subjectId"/> from <paramref name="groupId"/>.</summary>
   public ValueTask<bool> RemoveMemberFromGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      CancellationToken ct = default);

   /// <summary>Lists all active (non-expired) member subject identifiers in <paramref name="groupId"/>.</summary>
   public ValueTask<IReadOnlyList<string>> ListGroupMembersAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default);

   /// <summary>Assigns <paramref name="roleName"/> directly to <paramref name="subjectId"/> at <paramref name="scope"/>.</summary>
   public ValueTask AssignRoleToSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default);

   /// <summary>Revokes a direct role assignment from <paramref name="subjectId"/> at <paramref name="scope"/>.</summary>
   public ValueTask<bool> RevokeRoleFromSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default);

   /// <summary>Assigns <paramref name="roleName"/> to <paramref name="groupId"/> at <paramref name="scope"/> so all group members inherit it.</summary>
   public ValueTask AssignRoleToGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default);

   /// <summary>Revokes a role assignment from <paramref name="groupId"/> at <paramref name="scope"/>.</summary>
   public ValueTask<bool> RevokeRoleFromGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default);

   /// <summary>
   /// Resolves all active transitive group/team memberships for <paramref name="subjectId"/> and all effective role names
   /// granted directly or through those groups across <paramref name="scopeHierarchy"/>.
   /// </summary>
   public ValueTask<ResolvedSubjectMemberships> ResolveMembershipsAsync(
      string subjectId,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default);
}
