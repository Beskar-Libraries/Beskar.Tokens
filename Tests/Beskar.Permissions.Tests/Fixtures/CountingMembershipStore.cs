using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Tests.Fixtures;

internal sealed class CountingMembershipStore : IPermissionMembershipStore
{
   private readonly InMemoryPermissionMembershipStore _inner;
   private int _resolveMembershipsCalls;

   public CountingMembershipStore(TimeProvider? timeProvider = null)
   {
      _inner = new InMemoryPermissionMembershipStore(timeProvider);
   }

   public int ResolveMembershipsCalls => Volatile.Read(ref _resolveMembershipsCalls);

   public ValueTask UpsertGroupAsync(
      string groupId,
      string displayName,
      string? tenantId = null,
      PermissionScope scope = default,
      string? parentGroupId = null,
      CancellationToken ct = default)
      => _inner.UpsertGroupAsync(groupId, displayName, tenantId, scope, parentGroupId, ct);

   public ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
      => _inner.DeleteGroupAsync(groupId, tenantId, ct);

   public ValueTask<PermissionGroupInfo?> GetGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
      => _inner.GetGroupAsync(groupId, tenantId, ct);

   public ValueTask<IReadOnlyList<PermissionGroupInfo>> ListGroupsAsync(
      string? tenantId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default)
      => _inner.ListGroupsAsync(tenantId, scope, ct);

   public ValueTask AddMemberToGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => _inner.AddMemberToGroupAsync(groupId, subjectId, tenantId, expiresAtUtc, ct);

   public ValueTask<bool> RemoveMemberFromGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      CancellationToken ct = default)
      => _inner.RemoveMemberFromGroupAsync(groupId, subjectId, tenantId, ct);

   public ValueTask<IReadOnlyList<string>> ListGroupMembersAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default)
      => _inner.ListGroupMembersAsync(groupId, tenantId, ct);

   public ValueTask AssignRoleToSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => _inner.AssignRoleToSubjectAsync(subjectId, roleName, tenantId, scope, expiresAtUtc, ct);

   public ValueTask<bool> RevokeRoleFromSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => _inner.RevokeRoleFromSubjectAsync(subjectId, roleName, tenantId, scope, ct);

   public ValueTask AssignRoleToGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => _inner.AssignRoleToGroupAsync(groupId, roleName, tenantId, scope, expiresAtUtc, ct);

   public ValueTask<bool> RevokeRoleFromGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => _inner.RevokeRoleFromGroupAsync(groupId, roleName, tenantId, scope, ct);

   public ValueTask<ResolvedSubjectMemberships> ResolveMembershipsAsync(
      string subjectId,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      Interlocked.Increment(ref _resolveMembershipsCalls);
      return _inner.ResolveMembershipsAsync(subjectId, tenantId, scopeHierarchy, ct);
   }
}
