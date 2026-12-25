using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions;

/// <summary>
/// Thread-safe, tenant-isolated in-memory <see cref="IPermissionMembershipStore"/> supporting nested teams/groups
/// with cycle prevention, project-local group scoping, timed memberships, and scoped subject/group role assignments.
/// </summary>
public sealed class InMemoryPermissionMembershipStore : IPermissionMembershipStore
{
   private const int MaxGroupHierarchyDepth = 32;

   private readonly Lock _gate = new();
   private readonly TimeProvider _timeProvider;
   private readonly Dictionary<GroupKey, GroupEntry> _groups = [];
   private readonly Dictionary<MemberKey, DateTimeOffset?> _members = [];
   private readonly Dictionary<RoleAssignmentKey, DateTimeOffset?> _roleAssignments = [];

   /// <summary>Initializes a new <see cref="InMemoryPermissionMembershipStore"/>.</summary>
   public InMemoryPermissionMembershipStore(TimeProvider? timeProvider = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public ValueTask UpsertGroupAsync(
      string groupId,
      string displayName,
      string? tenantId = null,
      PermissionScope scope = default,
      string? parentGroupId = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ValidateIdentifier(groupId, nameof(groupId));
      ArgumentException.ThrowIfNullOrWhiteSpace(displayName);

      if (!string.IsNullOrEmpty(parentGroupId))
      {
         ValidateIdentifier(parentGroupId, nameof(parentGroupId));

         if (string.Equals(groupId, parentGroupId, StringComparison.Ordinal))
         {
            throw new InvalidOperationException($"Group '{groupId}' cannot be its own parent.");
         }
      }

      var tenantKey = NormalizeTenant(tenantId);
      var normalizedParent = string.IsNullOrEmpty(parentGroupId) ? null : parentGroupId;
      var now = _timeProvider.GetUtcNow();

      lock (_gate)
      {
         if (normalizedParent is not null)
         {
            var cursor = normalizedParent;
            var depth = 0;

            while (cursor is not null && depth < MaxGroupHierarchyDepth)
            {
               if (string.Equals(cursor, groupId, StringComparison.Ordinal))
               {
                  throw new InvalidOperationException($"Circular group hierarchy detected involving '{groupId}'.");
               }

               if (!_groups.TryGetValue(new GroupKey(tenantKey, cursor), out var parentEntry))
               {
                  break;
               }

               cursor = parentEntry.ParentGroupId;
               depth++;
            }

            if (depth >= MaxGroupHierarchyDepth)
            {
               throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
            }
         }

         var key = new GroupKey(tenantKey, groupId);
         var createdAt = _groups.TryGetValue(key, out var existing) ? existing.CreatedAtUtc : now;
         _groups[key] = new GroupEntry(groupId, displayName.Trim(), tenantId, scope, normalizedParent, createdAt);
      }

      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(groupId))
      {
         return ValueTask.FromResult(false);
      }

      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         var removed = _groups.Remove(new GroupKey(tenantKey, groupId));

         var childKeys = new List<GroupKey>();

         foreach (var pair in _groups)
         {
            if (string.Equals(pair.Key.TenantKey, tenantKey, StringComparison.Ordinal)
               && string.Equals(pair.Value.ParentGroupId, groupId, StringComparison.Ordinal))
            {
               childKeys.Add(pair.Key);
            }
         }

         for (var i = 0; i < childKeys.Count; i++)
         {
            var child = _groups[childKeys[i]];
            _groups[childKeys[i]] = child with { ParentGroupId = null };
         }

         var memberKeys = new List<MemberKey>();

         foreach (var key in _members.Keys)
         {
            if (string.Equals(key.TenantKey, tenantKey, StringComparison.Ordinal)
               && string.Equals(key.GroupId, groupId, StringComparison.Ordinal))
            {
               memberKeys.Add(key);
            }
         }

         for (var i = 0; i < memberKeys.Count; i++)
         {
            _members.Remove(memberKeys[i]);
         }

         var assignKeys = new List<RoleAssignmentKey>();

         foreach (var key in _roleAssignments.Keys)
         {
            if (key.Kind == PermissionPrincipalKind.Group
               && string.Equals(key.TenantKey, tenantKey, StringComparison.Ordinal)
               && string.Equals(key.PrincipalId, groupId, StringComparison.Ordinal))
            {
               assignKeys.Add(key);
            }
         }

         for (var i = 0; i < assignKeys.Count; i++)
         {
            _roleAssignments.Remove(assignKeys[i]);
         }

         return ValueTask.FromResult(removed);
      }
   }

   /// <inheritdoc />
   public ValueTask<PermissionGroupInfo?> GetGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(groupId))
      {
         return ValueTask.FromResult<PermissionGroupInfo?>(null);
      }

      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         if (!_groups.TryGetValue(new GroupKey(tenantKey, groupId), out var entry))
         {
            return ValueTask.FromResult<PermissionGroupInfo?>(null);
         }

         return ValueTask.FromResult<PermissionGroupInfo?>(entry.ToInfo());
      }
   }

   /// <inheritdoc />
   public ValueTask<IReadOnlyList<PermissionGroupInfo>> ListGroupsAsync(
      string? tenantId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         var list = new List<PermissionGroupInfo>();

         foreach (var pair in _groups)
         {
            if (!string.Equals(pair.Key.TenantKey, tenantKey, StringComparison.Ordinal))
            {
               continue;
            }

            if (scope.HasValue && !pair.Value.Scope.Equals(scope.Value))
            {
               continue;
            }

            list.Add(pair.Value.ToInfo());
         }

         return ValueTask.FromResult<IReadOnlyList<PermissionGroupInfo>>(list);
      }
   }

   /// <inheritdoc />
   public ValueTask AddMemberToGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      ValidateIdentifier(groupId, nameof(groupId));
      ValidateIdentifier(subjectId, nameof(subjectId));

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Membership expiry must be in the future.");
      }

      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         _members[new MemberKey(tenantKey, groupId, subjectId)] = expiresAtUtc;
      }

      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public ValueTask<bool> RemoveMemberFromGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(groupId) || string.IsNullOrWhiteSpace(subjectId))
      {
         return ValueTask.FromResult(false);
      }

      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         return ValueTask.FromResult(_members.Remove(new MemberKey(tenantKey, groupId, subjectId)));
      }
   }

   /// <inheritdoc />
   public ValueTask<IReadOnlyList<string>> ListGroupMembersAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(groupId))
      {
         return ValueTask.FromResult<IReadOnlyList<string>>([]);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var now = _timeProvider.GetUtcNow();

      lock (_gate)
      {
         var list = new List<string>();

         foreach (var pair in _members)
         {
            if (string.Equals(pair.Key.TenantKey, tenantKey, StringComparison.Ordinal)
               && string.Equals(pair.Key.GroupId, groupId, StringComparison.Ordinal)
               && (!pair.Value.HasValue || pair.Value.Value > now))
            {
               list.Add(pair.Key.SubjectId);
            }
         }

         return ValueTask.FromResult<IReadOnlyList<string>>(list);
      }
   }

   /// <inheritdoc />
   public ValueTask AssignRoleToSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => AssignRoleCore(PermissionPrincipalKind.Subject, subjectId, roleName, tenantId, scope, expiresAtUtc, ct);

   /// <inheritdoc />
   public ValueTask<bool> RevokeRoleFromSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RevokeRoleCore(PermissionPrincipalKind.Subject, subjectId, roleName, tenantId, scope, ct);

   /// <inheritdoc />
   public ValueTask AssignRoleToGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => AssignRoleCore(PermissionPrincipalKind.Group, groupId, roleName, tenantId, scope, expiresAtUtc, ct);

   /// <inheritdoc />
   public ValueTask<bool> RevokeRoleFromGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RevokeRoleCore(PermissionPrincipalKind.Group, groupId, roleName, tenantId, scope, ct);

   /// <inheritdoc />
   public ValueTask<ResolvedSubjectMemberships> ResolveMembershipsAsync(
      string subjectId,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ValueTask.FromResult(ResolvedSubjectMemberships.Empty);
      }

      var tenantKey = NormalizeTenant(tenantId);
      var scopes = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var now = _timeProvider.GetUtcNow();

      lock (_gate)
      {
         var effectiveGroups = new HashSet<string>(StringComparer.Ordinal);
         var expansionQueue = new Queue<(string GroupId, int Depth)>();

         foreach (var pair in _members)
         {
            if (!string.Equals(pair.Key.TenantKey, tenantKey, StringComparison.Ordinal)
               || !string.Equals(pair.Key.SubjectId, subjectId, StringComparison.Ordinal))
            {
               continue;
            }

            if (pair.Value.HasValue && pair.Value.Value <= now)
            {
               continue;
            }

            if (_groups.TryGetValue(new GroupKey(tenantKey, pair.Key.GroupId), out var groupEntry)
               && !groupEntry.Scope.IsGlobal
               && !scopes.Contains(groupEntry.Scope.Value))
            {
               continue;
            }

            if (effectiveGroups.Add(pair.Key.GroupId))
            {
               expansionQueue.Enqueue((pair.Key.GroupId, 0));
            }
         }

         while (expansionQueue.Count > 0)
         {
            var (currentGroupId, depth) = expansionQueue.Dequeue();

            if (depth >= MaxGroupHierarchyDepth)
            {
               continue;
            }

            if (!_groups.TryGetValue(new GroupKey(tenantKey, currentGroupId), out var currentEntry)
               || string.IsNullOrEmpty(currentEntry.ParentGroupId))
            {
               continue;
            }

            var parentId = currentEntry.ParentGroupId;

            if (_groups.TryGetValue(new GroupKey(tenantKey, parentId), out var parentEntry)
               && !parentEntry.Scope.IsGlobal
               && !scopes.Contains(parentEntry.Scope.Value))
            {
               continue;
            }

            if (effectiveGroups.Add(parentId))
            {
               expansionQueue.Enqueue((parentId, depth + 1));
            }
         }

         var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

         foreach (var pair in _roleAssignments)
         {
            if (!string.Equals(pair.Key.TenantKey, tenantKey, StringComparison.Ordinal))
            {
               continue;
            }

            if (pair.Value.HasValue && pair.Value.Value <= now)
            {
               continue;
            }

            if (!scopes.Contains(pair.Key.ScopeKey))
            {
               continue;
            }

            var matches = pair.Key.Kind == PermissionPrincipalKind.Subject
               ? string.Equals(pair.Key.PrincipalId, subjectId, StringComparison.Ordinal)
               : effectiveGroups.Contains(pair.Key.PrincipalId);

            if (matches)
            {
               roles.Add(pair.Key.RoleName);
            }
         }

         return ValueTask.FromResult(new ResolvedSubjectMemberships(
            effectiveGroups.Count == 0 ? [] : [.. effectiveGroups],
            roles.Count == 0 ? [] : [.. roles]));
      }
   }

   private ValueTask AssignRoleCore(
      PermissionPrincipalKind kind,
      string principalId,
      string roleName,
      string? tenantId,
      PermissionScope scope,
      DateTimeOffset? expiresAtUtc,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();
      ValidateIdentifier(principalId, nameof(principalId));
      ValidateIdentifier(roleName, nameof(roleName));

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Role assignment expiry must be in the future.");
      }

      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         _roleAssignments[new RoleAssignmentKey(tenantKey, kind, principalId, scope.Value, roleName)] = expiresAtUtc;
      }

      return ValueTask.CompletedTask;
   }

   private ValueTask<bool> RevokeRoleCore(
      PermissionPrincipalKind kind,
      string principalId,
      string roleName,
      string? tenantId,
      PermissionScope scope,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(principalId) || string.IsNullOrWhiteSpace(roleName))
      {
         return ValueTask.FromResult(false);
      }

      var tenantKey = NormalizeTenant(tenantId);

      lock (_gate)
      {
         return ValueTask.FromResult(_roleAssignments.Remove(new RoleAssignmentKey(tenantKey, kind, principalId, scope.Value, roleName)));
      }
   }

   private static HashSet<string> BuildEffectiveScopeSet(ReadOnlySpan<PermissionScope> scopeHierarchy)
   {
      var set = new HashSet<string>(StringComparer.Ordinal)
      {
         PermissionScope.Global.Value
      };

      for (var i = 0; i < scopeHierarchy.Length; i++)
      {
         set.Add(scopeHierarchy[i].Value);
      }

      return set;
   }

   private static string NormalizeTenant(string? tenantId)
      => string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;

   private static void ValidateIdentifier(string value, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);

      if (value.Length > 128)
      {
         throw new ArgumentException("Identifier exceeds 128 characters.", paramName);
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            throw new ArgumentException("Identifier cannot contain control characters.", paramName);
         }
      }
   }

   private readonly record struct GroupKey(string TenantKey, string GroupId);

   private readonly record struct MemberKey(string TenantKey, string GroupId, string SubjectId);

   private readonly record struct RoleAssignmentKey(
      string TenantKey,
      PermissionPrincipalKind Kind,
      string PrincipalId,
      string ScopeKey,
      string RoleName);

   private sealed record GroupEntry(
      string GroupId,
      string DisplayName,
      string? TenantId,
      PermissionScope Scope,
      string? ParentGroupId,
      DateTimeOffset CreatedAtUtc)
   {
      public PermissionGroupInfo ToInfo()
         => new(GroupId, DisplayName, TenantId, Scope, ParentGroupId, CreatedAtUtc);
   }
}
