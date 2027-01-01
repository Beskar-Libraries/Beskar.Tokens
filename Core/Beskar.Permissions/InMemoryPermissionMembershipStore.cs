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
   private const int MinPruneThreshold = 64;

   private readonly Lock _gate = new();
   private readonly TimeProvider _timeProvider;
   private readonly Dictionary<string, TenantMembershipState> _tenants = new(StringComparer.Ordinal);
   private readonly List<IPermissionGroupDeletionHandler> _strongDeletionHandlers = [];
   private readonly List<WeakReference<IPermissionGroupDeletionHandler>> _weakDeletionHandlers = [];
   private int _timedEntryCount;
   private int _nextPruneThreshold = MinPruneThreshold;

   /// <summary>Initializes a new <see cref="InMemoryPermissionMembershipStore"/>.</summary>
   public InMemoryPermissionMembershipStore(
      TimeProvider? timeProvider = null,
      IEnumerable<IPermissionGroupDeletionHandler>? groupDeletionHandlers = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;

      if (groupDeletionHandlers is not null)
      {
         foreach (var handler in groupDeletionHandlers)
         {
            if (handler is not null)
            {
               RegisterGroupDeletionHandler(handler);
            }
         }
      }
   }

   /// <summary>Registers a cleanup handler invoked whenever <see cref="DeleteGroupAsync"/> deletes a group.</summary>
   public void RegisterGroupDeletionHandler(IPermissionGroupDeletionHandler handler)
   {
      ArgumentNullException.ThrowIfNull(handler);

      lock (_gate)
      {
         for (var i = 0; i < _strongDeletionHandlers.Count; i++)
         {
            if (ReferenceEquals(_strongDeletionHandlers[i], handler))
            {
               return;
            }
         }

         _strongDeletionHandlers.Add(handler);
      }
   }

   internal void RegisterWeakGroupDeletionHandler(IPermissionGroupDeletionHandler handler)
   {
      lock (_gate)
      {
         for (var i = 0; i < _strongDeletionHandlers.Count; i++)
         {
            if (ReferenceEquals(_strongDeletionHandlers[i], handler))
            {
               return;
            }
         }

         for (var i = _weakDeletionHandlers.Count - 1; i >= 0; i--)
         {
            if (!_weakDeletionHandlers[i].TryGetTarget(out var target))
            {
               _weakDeletionHandlers.RemoveAt(i);
            }
            else if (ReferenceEquals(target, handler))
            {
               return;
            }
         }

         _weakDeletionHandlers.Add(new WeakReference<IPermissionGroupDeletionHandler>(handler));
      }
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

      var tenantKey = NormalizeTenant(tenantId);

      if (tenantKey.Length > 0)
      {
         ValidateIdentifier(tenantKey, nameof(tenantId));
      }

      if (!string.IsNullOrEmpty(parentGroupId))
      {
         ValidateIdentifier(parentGroupId, nameof(parentGroupId));

         if (string.Equals(groupId, parentGroupId, StringComparison.Ordinal))
         {
            throw new InvalidOperationException($"Group '{groupId}' cannot be its own parent.");
         }
      }

      var normalizedParent = string.IsNullOrEmpty(parentGroupId) ? null : parentGroupId;
      var now = _timeProvider.GetUtcNow();

      lock (_gate)
      {
         _tenants.TryGetValue(tenantKey, out var tenant);

         var upwardEdges = 0;

         if (normalizedParent is not null)
         {
            upwardEdges = 1;
            var cursor = normalizedParent;

            while (cursor is not null)
            {
               if (string.Equals(cursor, groupId, StringComparison.Ordinal))
               {
                  throw new InvalidOperationException($"Circular group hierarchy detected involving '{groupId}'.");
               }

               if (tenant is null || !tenant.Groups.TryGetValue(cursor, out var parentEntry))
               {
                  break;
               }

               if (string.IsNullOrEmpty(parentEntry.ParentGroupId))
               {
                  break;
               }

               cursor = parentEntry.ParentGroupId;
               upwardEdges++;

               if (upwardEdges >= MaxGroupHierarchyDepth)
               {
                  throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
               }
            }
         }

         var maxDescendantDepth = tenant is not null
            ? ComputeMaxDescendantDepthLocked(tenant, groupId, normalizedParent, upwardEdges)
            : 0;

         if (upwardEdges + 1 + maxDescendantDepth > MaxGroupHierarchyDepth)
         {
            throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
         }

         if (tenant is null)
         {
            tenant = new TenantMembershipState();
            _tenants[tenantKey] = tenant;
         }

         var createdAt = now;

         if (tenant.Groups.TryGetValue(groupId, out var existing))
         {
            createdAt = existing.CreatedAtUtc;

            if (existing.ParentGroupId is not null
               && !string.Equals(existing.ParentGroupId, normalizedParent, StringComparison.Ordinal))
            {
               RemoveChildLinkLocked(tenant, existing.ParentGroupId, groupId);
            }
         }

         tenant.Groups[groupId] = new GroupEntry(groupId, displayName.Trim(), tenantId, scope, normalizedParent, createdAt);

         if (normalizedParent is not null)
         {
            AddChildLinkLocked(tenant, normalizedParent, groupId);
         }
      }

      return ValueTask.CompletedTask;
   }

   /// <inheritdoc />
   public async ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (string.IsNullOrWhiteSpace(groupId))
      {
         return false;
      }

      var tenantKey = NormalizeTenant(tenantId);
      bool removed;
      List<IPermissionGroupDeletionHandler>? handlersToNotify;

      lock (_gate)
      {
         removed = RemoveGroupStateLocked(tenantKey, groupId);
         handlersToNotify = SnapshotLiveDeletionHandlersLocked();
      }

      if (handlersToNotify is not null)
      {
         for (var i = 0; i < handlersToNotify.Count; i++)
         {
            if (await handlersToNotify[i].OnGroupDeletedAsync(groupId, tenantId, ct).ConfigureAwait(false) > 0)
            {
               removed = true;
            }
         }
      }

      return removed;
   }

   private bool RemoveGroupStateLocked(string tenantKey, string groupId)
   {
      if (!_tenants.TryGetValue(tenantKey, out var tenant))
      {
         return false;
      }

      var removed = tenant.Groups.Remove(groupId, out var removedGroup);

      if (removed && removedGroup?.ParentGroupId is not null)
      {
         RemoveChildLinkLocked(tenant, removedGroup.ParentGroupId, groupId);
      }

      if (tenant.ChildrenByParent.Remove(groupId, out var children))
      {
         removed = true;

         foreach (var childId in children)
         {
            if (tenant.Groups.TryGetValue(childId, out var childEntry))
            {
               tenant.Groups[childId] = childEntry with { ParentGroupId = null };
            }
         }
      }

      if (tenant.GroupMembers.Remove(groupId, out var memberSubjects))
      {
         removed = true;

         foreach (var subjectId in memberSubjects)
         {
            if (tenant.SubjectGroups.TryGetValue(subjectId, out var subjectGroups))
            {
               if (subjectGroups.Remove(groupId, out var exp) && exp.HasValue)
               {
                  _timedEntryCount--;
               }

               if (subjectGroups.Count == 0)
               {
                  tenant.SubjectGroups.Remove(subjectId);
               }
            }
         }
      }

      if (tenant.RoleAssignmentsByPrincipal.Remove(new PrincipalKey(PermissionPrincipalKind.Group, groupId), out var groupRoles))
      {
         removed = true;

         foreach (var roleEntry in groupRoles.Values)
         {
            if (roleEntry.ExpiresAtUtc.HasValue)
            {
               _timedEntryCount--;
            }
         }
      }

      if (tenant.IsEmpty)
      {
         _tenants.Remove(tenantKey);
      }

      return removed;
   }

   private List<IPermissionGroupDeletionHandler>? SnapshotLiveDeletionHandlersLocked()
   {
      List<IPermissionGroupDeletionHandler>? list = null;

      for (var i = 0; i < _strongDeletionHandlers.Count; i++)
      {
         list ??= new List<IPermissionGroupDeletionHandler>(_strongDeletionHandlers.Count + _weakDeletionHandlers.Count);
         list.Add(_strongDeletionHandlers[i]);
      }

      for (var i = _weakDeletionHandlers.Count - 1; i >= 0; i--)
      {
         if (!_weakDeletionHandlers[i].TryGetTarget(out var target))
         {
            _weakDeletionHandlers.RemoveAt(i);
            continue;
         }

         var duplicate = false;

         if (list is not null)
         {
            for (var j = 0; j < list.Count; j++)
            {
               if (ReferenceEquals(list[j], target))
               {
                  duplicate = true;
                  break;
               }
            }
         }

         if (!duplicate)
         {
            list ??= new List<IPermissionGroupDeletionHandler>(2);
            list.Add(target);
         }
      }

      return list;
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
         if (!_tenants.TryGetValue(tenantKey, out var tenant)
            || !tenant.Groups.TryGetValue(groupId, out var entry))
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
         if (!_tenants.TryGetValue(tenantKey, out var tenant) || tenant.Groups.Count == 0)
         {
            return ValueTask.FromResult<IReadOnlyList<PermissionGroupInfo>>([]);
         }

         var list = new List<PermissionGroupInfo>(tenant.Groups.Count);

         foreach (var entry in tenant.Groups.Values)
         {
            if (scope.HasValue && !entry.Scope.Equals(scope.Value))
            {
               continue;
            }

            list.Add(entry.ToInfo());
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

      var tenantKey = NormalizeTenant(tenantId);

      if (tenantKey.Length > 0)
      {
         ValidateIdentifier(tenantKey, nameof(tenantId));
      }

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Membership expiry must be in the future.");
      }

      lock (_gate)
      {
         if (!_tenants.TryGetValue(tenantKey, out var tenant))
         {
            tenant = new TenantMembershipState();
            _tenants[tenantKey] = tenant;
         }

         if (!tenant.SubjectGroups.TryGetValue(subjectId, out var subjectGroups))
         {
            subjectGroups = new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal);
            tenant.SubjectGroups[subjectId] = subjectGroups;
         }

         var hadTimed = subjectGroups.TryGetValue(groupId, out var existingExpiry) && existingExpiry.HasValue;
         subjectGroups[groupId] = expiresAtUtc;

         if (!tenant.GroupMembers.TryGetValue(groupId, out var members))
         {
            members = new HashSet<string>(StringComparer.Ordinal);
            tenant.GroupMembers[groupId] = members;
         }

         members.Add(subjectId);

         if (!hadTimed && expiresAtUtc.HasValue)
         {
            _timedEntryCount++;
         }
         else if (hadTimed && !expiresAtUtc.HasValue)
         {
            _timedEntryCount--;
         }

         if (_timedEntryCount >= _nextPruneThreshold)
         {
            PruneExpiredLocked(now);
         }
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
         if (!_tenants.TryGetValue(tenantKey, out var tenant)
            || !tenant.SubjectGroups.TryGetValue(subjectId, out var subjectGroups))
         {
            return ValueTask.FromResult(false);
         }

         var removed = subjectGroups.Remove(groupId, out var exp);

         if (removed)
         {
            if (exp.HasValue)
            {
               _timedEntryCount--;
            }

            if (subjectGroups.Count == 0)
            {
               tenant.SubjectGroups.Remove(subjectId);
            }

            if (tenant.GroupMembers.TryGetValue(groupId, out var members))
            {
               members.Remove(subjectId);

               if (members.Count == 0)
               {
                  tenant.GroupMembers.Remove(groupId);
               }
            }

            if (tenant.IsEmpty)
            {
               _tenants.Remove(tenantKey);
            }
         }

         return ValueTask.FromResult(removed);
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
         if (!_tenants.TryGetValue(tenantKey, out var tenant)
            || !tenant.GroupMembers.TryGetValue(groupId, out var members)
            || members.Count == 0)
         {
            return ValueTask.FromResult<IReadOnlyList<string>>([]);
         }

         var list = new List<string>(members.Count);
         List<string>? expiredSubjects = null;

         foreach (var subjectId in members)
         {
            if (!tenant.SubjectGroups.TryGetValue(subjectId, out var subjectGroups)
               || !subjectGroups.TryGetValue(groupId, out var exp))
            {
               expiredSubjects ??= [];
               expiredSubjects.Add(subjectId);
               continue;
            }

            if (exp.HasValue && exp.Value <= now)
            {
               expiredSubjects ??= [];
               expiredSubjects.Add(subjectId);
               continue;
            }

            list.Add(subjectId);
         }

         if (expiredSubjects is not null)
         {
            for (var i = 0; i < expiredSubjects.Count; i++)
            {
               var subjectId = expiredSubjects[i];
               members.Remove(subjectId);

               if (tenant.SubjectGroups.TryGetValue(subjectId, out var subjectGroups)
                  && subjectGroups.Remove(groupId, out var exp))
               {
                  if (exp.HasValue)
                  {
                     _timedEntryCount--;
                  }

                  if (subjectGroups.Count == 0)
                  {
                     tenant.SubjectGroups.Remove(subjectId);
                  }
               }
            }

            if (members.Count == 0)
            {
               tenant.GroupMembers.Remove(groupId);
            }

            if (tenant.IsEmpty)
            {
               _tenants.Remove(tenantKey);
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
         if (!_tenants.TryGetValue(tenantKey, out var tenant))
         {
            return ValueTask.FromResult(ResolvedSubjectMemberships.Empty);
         }

         var effectiveGroups = new HashSet<string>(StringComparer.Ordinal);
         var expansionQueue = new Queue<(string GroupId, int Depth)>();

         if (tenant.SubjectGroups.TryGetValue(subjectId, out var directGroups))
         {
            List<string>? expiredGroups = null;

            foreach (var pair in directGroups)
            {
               if (pair.Value.HasValue && pair.Value.Value <= now)
               {
                  expiredGroups ??= [];
                  expiredGroups.Add(pair.Key);
                  continue;
               }

               if (tenant.Groups.TryGetValue(pair.Key, out var groupEntry)
                  && !groupEntry.Scope.IsGlobal
                  && !scopes.Contains(groupEntry.Scope.Value))
               {
                  continue;
               }

               if (effectiveGroups.Add(pair.Key))
               {
                  expansionQueue.Enqueue((pair.Key, 0));
               }
            }

            if (expiredGroups is not null)
            {
               for (var i = 0; i < expiredGroups.Count; i++)
               {
                  var expiredGroupId = expiredGroups[i];

                  if (directGroups.Remove(expiredGroupId, out var exp) && exp.HasValue)
                  {
                     _timedEntryCount--;
                  }

                  if (tenant.GroupMembers.TryGetValue(expiredGroupId, out var members))
                  {
                     members.Remove(subjectId);

                     if (members.Count == 0)
                     {
                        tenant.GroupMembers.Remove(expiredGroupId);
                     }
                  }
               }

               if (directGroups.Count == 0)
               {
                  tenant.SubjectGroups.Remove(subjectId);
               }
            }
         }

         while (expansionQueue.Count > 0)
         {
            var (currentGroupId, depth) = expansionQueue.Dequeue();

            if (depth >= MaxGroupHierarchyDepth)
            {
               continue;
            }

            if (!tenant.Groups.TryGetValue(currentGroupId, out var currentEntry)
               || string.IsNullOrEmpty(currentEntry.ParentGroupId))
            {
               continue;
            }

            var parentId = currentEntry.ParentGroupId;

            if (tenant.Groups.TryGetValue(parentId, out var parentEntry)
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

         CollectPrincipalRolesLocked(
            tenant,
            new PrincipalKey(PermissionPrincipalKind.Subject, subjectId),
            scopes,
            now,
            roles);

         foreach (var groupId in effectiveGroups)
         {
            CollectPrincipalRolesLocked(
               tenant,
               new PrincipalKey(PermissionPrincipalKind.Group, groupId),
               scopes,
               now,
               roles);
         }

         if (tenant.IsEmpty)
         {
            _tenants.Remove(tenantKey);
         }

         return ValueTask.FromResult(new ResolvedSubjectMemberships(
            effectiveGroups.Count == 0 ? [] : [.. effectiveGroups],
            roles.Count == 0 ? [] : [.. roles]));
      }
   }

   private void CollectPrincipalRolesLocked(
      TenantMembershipState tenant,
      PrincipalKey principalKey,
      HashSet<string> scopes,
      DateTimeOffset now,
      HashSet<string> roles)
   {
      if (!tenant.RoleAssignmentsByPrincipal.TryGetValue(principalKey, out var assignments))
      {
         return;
      }

      List<PrincipalRoleKey>? expiredKeys = null;

      foreach (var pair in assignments)
      {
         if (pair.Value.ExpiresAtUtc.HasValue && pair.Value.ExpiresAtUtc.Value <= now)
         {
            expiredKeys ??= [];
            expiredKeys.Add(pair.Key);
            continue;
         }

         if (scopes.Contains(pair.Key.ScopeKey))
         {
            roles.Add(pair.Value.RoleName);
         }
      }

      if (expiredKeys is not null)
      {
         for (var i = 0; i < expiredKeys.Count; i++)
         {
            if (assignments.Remove(expiredKeys[i], out var removed) && removed.ExpiresAtUtc.HasValue)
            {
               _timedEntryCount--;
            }
         }

         if (assignments.Count == 0)
         {
            tenant.RoleAssignmentsByPrincipal.Remove(principalKey);
         }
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
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);

      var trimmedRole = roleName.Trim();
      ValidateIdentifier(trimmedRole, nameof(roleName));

      var tenantKey = NormalizeTenant(tenantId);

      if (tenantKey.Length > 0)
      {
         ValidateIdentifier(tenantKey, nameof(tenantId));
      }

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Role assignment expiry must be in the future.");
      }

      var principalKey = new PrincipalKey(kind, principalId);
      var roleKey = new PrincipalRoleKey(scope.Value, trimmedRole);

      lock (_gate)
      {
         if (!_tenants.TryGetValue(tenantKey, out var tenant))
         {
            tenant = new TenantMembershipState();
            _tenants[tenantKey] = tenant;
         }

         if (!tenant.RoleAssignmentsByPrincipal.TryGetValue(principalKey, out var assignments))
         {
            assignments = [];
            tenant.RoleAssignmentsByPrincipal[principalKey] = assignments;
         }

         var hadTimed = assignments.TryGetValue(roleKey, out var existingEntry) && existingEntry.ExpiresAtUtc.HasValue;
         assignments[roleKey] = new RoleAssignmentEntry(trimmedRole, expiresAtUtc);

         if (!hadTimed && expiresAtUtc.HasValue)
         {
            _timedEntryCount++;
         }
         else if (hadTimed && !expiresAtUtc.HasValue)
         {
            _timedEntryCount--;
         }

         if (_timedEntryCount >= _nextPruneThreshold)
         {
            PruneExpiredLocked(now);
         }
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

      var trimmedRole = roleName.Trim();
      var tenantKey = NormalizeTenant(tenantId);
      var principalKey = new PrincipalKey(kind, principalId);
      var roleKey = new PrincipalRoleKey(scope.Value, trimmedRole);

      lock (_gate)
      {
         if (!_tenants.TryGetValue(tenantKey, out var tenant)
            || !tenant.RoleAssignmentsByPrincipal.TryGetValue(principalKey, out var assignments))
         {
            return ValueTask.FromResult(false);
         }

         var removed = assignments.Remove(roleKey, out var removedEntry);

         if (removed)
         {
            if (removedEntry.ExpiresAtUtc.HasValue)
            {
               _timedEntryCount--;
            }

            if (assignments.Count == 0)
            {
               tenant.RoleAssignmentsByPrincipal.Remove(principalKey);
            }

            if (tenant.IsEmpty)
            {
               _tenants.Remove(tenantKey);
            }
         }

         return ValueTask.FromResult(removed);
      }
   }

   private void PruneExpiredLocked(DateTimeOffset now)
   {
      var activeTimed = 0;
      List<string>? emptyTenants = null;

      foreach (var tenantPair in _tenants)
      {
         var tenant = tenantPair.Value;
         List<string>? emptySubjects = null;

         foreach (var subjectPair in tenant.SubjectGroups)
         {
            var subjectId = subjectPair.Key;
            var groups = subjectPair.Value;
            List<string>? expiredGroups = null;

            foreach (var groupPair in groups)
            {
               if (!groupPair.Value.HasValue)
               {
                  continue;
               }

               if (groupPair.Value.Value <= now)
               {
                  expiredGroups ??= [];
                  expiredGroups.Add(groupPair.Key);
               }
               else
               {
                  activeTimed++;
               }
            }

            if (expiredGroups is not null)
            {
               for (var i = 0; i < expiredGroups.Count; i++)
               {
                  var expiredGroupId = expiredGroups[i];
                  groups.Remove(expiredGroupId);

                  if (tenant.GroupMembers.TryGetValue(expiredGroupId, out var members))
                  {
                     members.Remove(subjectId);

                     if (members.Count == 0)
                     {
                        tenant.GroupMembers.Remove(expiredGroupId);
                     }
                  }
               }

               if (groups.Count == 0)
               {
                  emptySubjects ??= [];
                  emptySubjects.Add(subjectId);
               }
            }
         }

         if (emptySubjects is not null)
         {
            for (var i = 0; i < emptySubjects.Count; i++)
            {
               tenant.SubjectGroups.Remove(emptySubjects[i]);
            }
         }

         List<PrincipalKey>? emptyPrincipals = null;

         foreach (var principalPair in tenant.RoleAssignmentsByPrincipal)
         {
            var assignments = principalPair.Value;
            List<PrincipalRoleKey>? expiredRoles = null;

            foreach (var rolePair in assignments)
            {
               if (!rolePair.Value.ExpiresAtUtc.HasValue)
               {
                  continue;
               }

               if (rolePair.Value.ExpiresAtUtc.Value <= now)
               {
                  expiredRoles ??= [];
                  expiredRoles.Add(rolePair.Key);
               }
               else
               {
                  activeTimed++;
               }
            }

            if (expiredRoles is not null)
            {
               for (var i = 0; i < expiredRoles.Count; i++)
               {
                  assignments.Remove(expiredRoles[i]);
               }

               if (assignments.Count == 0)
               {
                  emptyPrincipals ??= [];
                  emptyPrincipals.Add(principalPair.Key);
               }
            }
         }

         if (emptyPrincipals is not null)
         {
            for (var i = 0; i < emptyPrincipals.Count; i++)
            {
               tenant.RoleAssignmentsByPrincipal.Remove(emptyPrincipals[i]);
            }
         }

         if (tenant.IsEmpty)
         {
            emptyTenants ??= [];
            emptyTenants.Add(tenantPair.Key);
         }
      }

      if (emptyTenants is not null)
      {
         for (var i = 0; i < emptyTenants.Count; i++)
         {
            _tenants.Remove(emptyTenants[i]);
         }
      }

      _timedEntryCount = activeTimed;
      _nextPruneThreshold = Math.Max(MinPruneThreshold, activeTimed * 2);
   }

   private static int ComputeMaxDescendantDepthLocked(
      TenantMembershipState tenant,
      string rootGroupId,
      string? candidateParentId,
      int upwardEdges)
   {
      if (!tenant.ChildrenByParent.TryGetValue(rootGroupId, out var rootChildren) || rootChildren.Count == 0)
      {
         return 0;
      }

      var visited = new HashSet<string>(StringComparer.Ordinal) { rootGroupId };
      var queue = new Queue<(string GroupId, int Depth)>();
      var maxDepth = 0;

      queue.Enqueue((rootGroupId, 0));

      while (queue.Count > 0)
      {
         var (currentId, depth) = queue.Dequeue();

         if (!tenant.ChildrenByParent.TryGetValue(currentId, out var children))
         {
            continue;
         }

         foreach (var childId in children)
         {
            if (candidateParentId is not null && string.Equals(childId, candidateParentId, StringComparison.Ordinal))
            {
               throw new InvalidOperationException($"Circular group hierarchy detected involving '{rootGroupId}'.");
            }

            if (!visited.Add(childId))
            {
               continue;
            }

            var nextDepth = depth + 1;

            if (nextDepth > maxDepth)
            {
               maxDepth = nextDepth;
            }

            if (upwardEdges + 1 + maxDepth > MaxGroupHierarchyDepth)
            {
               throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
            }

            queue.Enqueue((childId, nextDepth));
         }
      }

      return maxDepth;
   }

   private static void AddChildLinkLocked(TenantMembershipState tenant, string parentId, string childId)
   {
      if (!tenant.ChildrenByParent.TryGetValue(parentId, out var children))
      {
         children = new HashSet<string>(StringComparer.Ordinal);
         tenant.ChildrenByParent[parentId] = children;
      }

      children.Add(childId);
   }

   private static void RemoveChildLinkLocked(TenantMembershipState tenant, string parentId, string childId)
   {
      if (tenant.ChildrenByParent.TryGetValue(parentId, out var children))
      {
         children.Remove(childId);

         if (children.Count == 0)
         {
            tenant.ChildrenByParent.Remove(parentId);
         }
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

   private sealed class TenantMembershipState
   {
      public Dictionary<string, GroupEntry> Groups { get; } = new(StringComparer.Ordinal);

      public Dictionary<string, HashSet<string>> ChildrenByParent { get; } = new(StringComparer.Ordinal);

      public Dictionary<string, Dictionary<string, DateTimeOffset?>> SubjectGroups { get; } = new(StringComparer.Ordinal);

      public Dictionary<string, HashSet<string>> GroupMembers { get; } = new(StringComparer.Ordinal);

      public Dictionary<PrincipalKey, Dictionary<PrincipalRoleKey, RoleAssignmentEntry>> RoleAssignmentsByPrincipal { get; } = [];

      public bool IsEmpty
         => Groups.Count == 0
            && ChildrenByParent.Count == 0
            && SubjectGroups.Count == 0
            && GroupMembers.Count == 0
            && RoleAssignmentsByPrincipal.Count == 0;
   }

   private readonly record struct PrincipalKey(PermissionPrincipalKind Kind, string PrincipalId) : IEquatable<PrincipalKey>
   {
      public bool Equals(PrincipalKey other)
         => Kind == other.Kind
            && string.Equals(PrincipalId, other.PrincipalId, StringComparison.Ordinal);

      public override int GetHashCode()
         => HashCode.Combine(Kind, StringComparer.Ordinal.GetHashCode(PrincipalId));
   }

   private readonly record struct PrincipalRoleKey(string ScopeKey, string RoleName) : IEquatable<PrincipalRoleKey>
   {
      public bool Equals(PrincipalRoleKey other)
         => string.Equals(ScopeKey, other.ScopeKey, StringComparison.Ordinal)
            && string.Equals(RoleName, other.RoleName, StringComparison.OrdinalIgnoreCase);

      public override int GetHashCode()
         => HashCode.Combine(
            StringComparer.Ordinal.GetHashCode(ScopeKey),
            StringComparer.OrdinalIgnoreCase.GetHashCode(RoleName));
   }

   private readonly record struct RoleAssignmentEntry(string RoleName, DateTimeOffset? ExpiresAtUtc);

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
