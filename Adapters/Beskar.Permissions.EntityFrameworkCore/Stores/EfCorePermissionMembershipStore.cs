using System.Globalization;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Beskar.Permissions.EntityFrameworkCore.Stores;

/// <summary>
/// Entity Framework Core backed <see cref="IPermissionMembershipStore"/> persisting teams, nested groups,
/// project-local groups, member assignments, and scoped subject/group role bindings across any EF Core provider.
/// </summary>
/// <typeparam name="TDbContext">The EF Core <see cref="DbContext"/> hosting the Beskar permissions model.</typeparam>
public sealed class EfCorePermissionMembershipStore<TDbContext> : IPermissionMembershipStore, IDisposable
   where TDbContext : DbContext
{
   private const int MaxGroupHierarchyDepth = 32;
   private const int MaxDisplayNameLength = 256;
   private const int MaxUpsertConflictRetries = 3;
   private const int SqlInClauseBatchSize = 500;

   private readonly IDbContextFactory<TDbContext> _contextFactory;
   private readonly EfCorePermissionsFactoryCoordinator _coordinator;
   private readonly TimeProvider _timeProvider;
   private readonly DisposableAsyncGate _hierarchyGate = new();
   private readonly Lock _handlersGate = new();
   private readonly List<IPermissionGroupDeletionHandler> _deletionHandlers = [];

   /// <summary>Initializes a new <see cref="EfCorePermissionMembershipStore{TDbContext}"/>.</summary>
   public EfCorePermissionMembershipStore(
      IDbContextFactory<TDbContext> contextFactory,
      TimeProvider? timeProvider = null,
      IEnumerable<IPermissionGroupDeletionHandler>? groupDeletionHandlers = null)
   {
      ArgumentNullException.ThrowIfNull(contextFactory);
      _contextFactory = contextFactory;
      _coordinator = EfCorePermissionsFactoryCoordinator.ForFactory(contextFactory);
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

      lock (_handlersGate)
      {
         for (var i = 0; i < _deletionHandlers.Count; i++)
         {
            if (ReferenceEquals(_deletionHandlers[i], handler))
            {
               return;
            }
         }

         _deletionHandlers.Add(handler);
      }
   }

   /// <inheritdoc />
   public async ValueTask UpsertGroupAsync(
      string groupId,
      string displayName,
      string? tenantId = null,
      PermissionScope scope = default,
      string? parentGroupId = null,
      CancellationToken ct = default)
   {
      ValidateIdentifier(groupId, nameof(groupId));
      var trimmedDisplayName = ValidateDisplayName(displayName);
      var tenantKey = NormalizeTenant(tenantId);

      var normalizedParent = string.IsNullOrEmpty(parentGroupId) ? null : parentGroupId;

      if (normalizedParent is not null)
      {
         ValidateIdentifier(normalizedParent, nameof(parentGroupId));

         if (string.Equals(groupId, normalizedParent, StringComparison.Ordinal))
         {
            throw new InvalidOperationException($"Group '{groupId}' cannot be its own parent.");
         }
      }

      var keyHash = PermissionEntityKeyHash.ForGroup(tenantKey, groupId);
      await _hierarchyGate.EnterAsync(this, ct).ConfigureAwait(false);

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var groupSet = db.Set<PermissionGroupEntity>();

            await ValidateHierarchyBoundsAsync(groupSet, tenantKey, groupId, normalizedParent, ct).ConfigureAwait(false);

            var existing = await groupSet.FindAsync([keyHash], ct).ConfigureAwait(false);
            var wasNew = existing is null;
            var previousDisplayName = existing?.DisplayName;
            var previousScopeKey = existing?.ScopeKey;
            var previousParent = existing?.ParentGroupId;

            if (existing is null)
            {
               groupSet.Add(new PermissionGroupEntity
               {
                  KeyHash = keyHash,
                  TenantId = tenantKey,
                  GroupId = groupId,
                  DisplayName = trimmedDisplayName,
                  ScopeKey = scope.Value,
                  ParentGroupId = normalizedParent,
                  CreatedAtUtcTicks = nowTicks
               });
            }
            else
            {
               EnsureGroupEntityMatches(existing, tenantKey, groupId);
               existing.DisplayName = trimmedDisplayName;
               existing.ScopeKey = scope.Value;
               existing.ParentGroupId = normalizedParent;
            }

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
            }
            catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }

            if (normalizedParent is not null)
            {
               var postCommitViolation = await CheckPostCommitHierarchyViolationAsync(
                  tenantKey,
                  groupId,
                  normalizedParent,
                  CancellationToken.None).ConfigureAwait(false);

               if (postCommitViolation is not null)
               {
                  await RollbackGroupUpsertAsync(
                     keyHash,
                     tenantKey,
                     groupId,
                     wasNew,
                     trimmedDisplayName,
                     scope.Value,
                     normalizedParent,
                     previousDisplayName,
                     previousScopeKey,
                     previousParent,
                     postCommitViolation).ConfigureAwait(false);

                  throw new InvalidOperationException(postCommitViolation);
               }
            }

            return;
         }
      }
      finally
      {
         _hierarchyGate.Exit();
      }
   }

   /// <inheritdoc />
   public async ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(groupId) || PermissionEntityKeyHash.HasUnpairedSurrogates(groupId.AsSpan()))
      {
         return false;
      }

      var keyHash = PermissionEntityKeyHash.ForGroup(tenantKey, groupId);
      var removedAny = false;
      HashSet<string>? deletedOverrideSets = null;

      await _hierarchyGate.EnterAsync(this, ct).ConfigureAwait(false);

      try
      {
         await _coordinator.EnterGroupOverrideGateAsync(ct).ConfigureAwait(false);

         try
         {
            for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
            {
               await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
               var strategy = db.Database.CreateExecutionStrategy();

               try
               {
                  (removedAny, deletedOverrideSets) = await strategy.ExecuteAsync(async () =>
                  {
                     db.ChangeTracker.Clear();
                     await using var tx = await TryBeginTransactionAsync(db, ct).ConfigureAwait(false);
                     var groupSet = db.Set<PermissionGroupEntity>();
                     var existing = await groupSet.FindAsync([keyHash], ct).ConfigureAwait(false);
                     var localRemoved = existing is not null;
                     HashSet<string>? localOverrideSets = null;

                     var children = await groupSet
                        .Where(g => g.TenantId == tenantKey && g.ParentGroupId == groupId)
                        .ToListAsync(ct)
                        .ConfigureAwait(false);

                     for (var i = 0; i < children.Count; i++)
                     {
                        if (string.Equals(children[i].TenantId, tenantKey, StringComparison.Ordinal)
                           && string.Equals(children[i].ParentGroupId, groupId, StringComparison.Ordinal))
                        {
                           children[i].ParentGroupId = null;
                           localRemoved = true;
                        }
                     }

                     var members = await db.Set<PermissionGroupMemberEntity>()
                        .Where(m => m.TenantId == tenantKey && m.GroupId == groupId)
                        .ToListAsync(ct)
                        .ConfigureAwait(false);

                     for (var i = 0; i < members.Count; i++)
                     {
                        if (string.Equals(members[i].TenantId, tenantKey, StringComparison.Ordinal)
                           && string.Equals(members[i].GroupId, groupId, StringComparison.Ordinal))
                        {
                           db.Set<PermissionGroupMemberEntity>().Remove(members[i]);
                           localRemoved = true;
                        }
                     }

                     var assignments = await db.Set<PermissionRoleAssignmentEntity>()
                        .Where(a => a.TenantId == tenantKey
                           && a.PrincipalKind == (byte)PermissionPrincipalKind.Group
                           && a.PrincipalId == groupId)
                        .ToListAsync(ct)
                        .ConfigureAwait(false);

                     for (var i = 0; i < assignments.Count; i++)
                     {
                        if (string.Equals(assignments[i].TenantId, tenantKey, StringComparison.Ordinal)
                           && string.Equals(assignments[i].PrincipalId, groupId, StringComparison.Ordinal))
                        {
                           db.Set<PermissionRoleAssignmentEntity>().Remove(assignments[i]);
                           localRemoved = true;
                        }
                     }

                     if (db.Model.FindEntityType(typeof(PermissionOverrideEntity)) is not null)
                     {
                        var groupOverrides = await db.Set<PermissionOverrideEntity>()
                           .Where(o => o.TenantId == tenantKey
                              && o.PrincipalKind == (byte)PermissionPrincipalKind.Group
                              && o.PrincipalId == groupId)
                           .ToListAsync(ct)
                           .ConfigureAwait(false);

                        for (var i = 0; i < groupOverrides.Count; i++)
                        {
                           if (string.Equals(groupOverrides[i].TenantId, tenantKey, StringComparison.Ordinal)
                              && string.Equals(groupOverrides[i].PrincipalId, groupId, StringComparison.Ordinal))
                           {
                              db.Set<PermissionOverrideEntity>().Remove(groupOverrides[i]);
                              localRemoved = true;
                              localOverrideSets ??= new HashSet<string>(StringComparer.Ordinal);
                              localOverrideSets.Add(groupOverrides[i].PermissionSet);
                           }
                        }
                     }

                     if (existing is not null)
                     {
                        EnsureGroupEntityMatches(existing, tenantKey, groupId);
                        groupSet.Remove(existing);
                     }

                     await db.SaveChangesAsync(ct).ConfigureAwait(false);

                     if (tx is not null)
                     {
                        await tx.CommitAsync(ct).ConfigureAwait(false);
                     }

                     return (localRemoved, localOverrideSets);
                  }).ConfigureAwait(false);

                  break;
               }
               catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
               {
                  continue;
               }
            }

            _coordinator.NotifyOverridesDeleted(deletedOverrideSets);
         }
         finally
         {
            _coordinator.ExitGroupOverrideGate();
         }
      }
      finally
      {
         _hierarchyGate.Exit();
      }

      IPermissionGroupDeletionHandler[]? handlersSnapshot = null;

      lock (_handlersGate)
      {
         if (_deletionHandlers.Count > 0)
         {
            handlersSnapshot = [.. _deletionHandlers];
         }
      }

      if (handlersSnapshot is not null)
      {
         for (var i = 0; i < handlersSnapshot.Length; i++)
         {
            if (await handlersSnapshot[i].OnGroupDeletedAsync(groupId, tenantId, ct).ConfigureAwait(false) > 0)
            {
               removedAny = true;
            }
         }
      }

      return removedAny;
   }

   /// <inheritdoc />
   public async ValueTask<PermissionGroupInfo?> GetGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(groupId) || PermissionEntityKeyHash.HasUnpairedSurrogates(groupId.AsSpan()))
      {
         return null;
      }

      var keyHash = PermissionEntityKeyHash.ForGroup(tenantKey, groupId);

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var row = await db.Set<PermissionGroupEntity>()
         .AsNoTracking()
         .FirstOrDefaultAsync(g => g.KeyHash == keyHash, ct)
         .ConfigureAwait(false);

      if (row is not null)
      {
         EnsureGroupEntityMatches(row, tenantKey, groupId);
         return ToInfo(row);
      }

      return null;
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyList<PermissionGroupInfo>> ListGroupsAsync(
      string? tenantId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var query = db.Set<PermissionGroupEntity>()
         .AsNoTracking()
         .Where(g => g.TenantId == tenantKey);

      if (scope.HasValue)
      {
         var scopeVal = scope.Value.Value;
         query = query.Where(g => g.ScopeKey == scopeVal);
      }

      var rows = await query.ToListAsync(ct).ConfigureAwait(false);
      var result = new List<PermissionGroupInfo>(rows.Count);

      for (var i = 0; i < rows.Count; i++)
      {
         var row = rows[i];

         if (!string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal))
         {
            continue;
         }

         if (scope.HasValue && !string.Equals(row.ScopeKey, scope.Value.Value, StringComparison.Ordinal))
         {
            continue;
         }

         result.Add(ToInfo(row));
      }

      return result;
   }

   /// <inheritdoc />
   public async ValueTask AddMemberToGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
   {
      ValidateIdentifier(groupId, nameof(groupId));
      ValidateIdentifier(subjectId, nameof(subjectId));
      var tenantKey = NormalizeTenant(tenantId);

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Membership expiry must be in the future.");
      }

      long? expTicks = expiresAtUtc?.UtcTicks;
      var keyHash = PermissionEntityKeyHash.ForGroupMember(tenantKey, groupId, subjectId);

      await _hierarchyGate.EnterAsync(this, ct).ConfigureAwait(false);

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionGroupMemberEntity>();
            var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (existing is null)
            {
               set.Add(new PermissionGroupMemberEntity
               {
                  KeyHash = keyHash,
                  TenantId = tenantKey,
                  GroupId = groupId,
                  SubjectId = subjectId,
                  AddedAtUtcTicks = now.UtcTicks,
                  ExpiresAtUtcTicks = expTicks
               });
            }
            else
            {
               EnsureGroupMemberEntityMatches(existing, tenantKey, groupId, subjectId);
               existing.AddedAtUtcTicks = now.UtcTicks;
               existing.ExpiresAtUtcTicks = expTicks;
            }

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               return;
            }
            catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
         }
      }
      finally
      {
         _hierarchyGate.Exit();
      }
   }

   /// <inheritdoc />
   public async ValueTask<bool> RemoveMemberFromGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(groupId)
         || string.IsNullOrWhiteSpace(subjectId)
         || PermissionEntityKeyHash.HasUnpairedSurrogates(groupId.AsSpan())
         || PermissionEntityKeyHash.HasUnpairedSurrogates(subjectId.AsSpan()))
      {
         return false;
      }

      var keyHash = PermissionEntityKeyHash.ForGroupMember(tenantKey, groupId, subjectId);

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<PermissionGroupMemberEntity>();
         var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

         if (existing is null)
         {
            return false;
         }

         EnsureGroupMemberEntityMatches(existing, tenantKey, groupId, subjectId);
         set.Remove(existing);

         try
         {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return true;
         }
         catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
         {
            continue;
         }
         catch (DbUpdateConcurrencyException)
         {
            return false;
         }
      }

      return false;
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyList<string>> ListGroupMembersAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(groupId))
      {
         return [];
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var rows = await db.Set<PermissionGroupMemberEntity>()
         .AsNoTracking()
         .Where(m => m.TenantId == tenantKey
            && m.GroupId == groupId
            && (m.ExpiresAtUtcTicks == null || m.ExpiresAtUtcTicks > nowTicks))
         .ToListAsync(ct)
         .ConfigureAwait(false);

      var result = new List<string>(rows.Count);

      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].GroupId, groupId, StringComparison.Ordinal))
         {
            result.Add(rows[i].SubjectId);
         }
      }

      return result;
   }

   /// <inheritdoc />
   public ValueTask AssignRoleToSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => AssignRoleCoreAsync(PermissionPrincipalKind.Subject, subjectId, roleName, tenantId, scope, expiresAtUtc, ct);

   /// <inheritdoc />
   public ValueTask<bool> RevokeRoleFromSubjectAsync(
      string subjectId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RevokeRoleCoreAsync(PermissionPrincipalKind.Subject, subjectId, roleName, tenantId, scope, ct);

   /// <inheritdoc />
   public ValueTask AssignRoleToGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      CancellationToken ct = default)
      => AssignRoleCoreAsync(PermissionPrincipalKind.Group, groupId, roleName, tenantId, scope, expiresAtUtc, ct);

   /// <inheritdoc />
   public ValueTask<bool> RevokeRoleFromGroupAsync(
      string groupId,
      string roleName,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default)
      => RevokeRoleCoreAsync(PermissionPrincipalKind.Group, groupId, roleName, tenantId, scope, ct);

   /// <inheritdoc />
   public async ValueTask<ResolvedSubjectMemberships> ResolveMembershipsAsync(
      string subjectId,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ResolvedSubjectMemberships.Empty;
      }

      var scopeSet = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var scopeArray = scopeSet.ToArray();
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);

      var directMemberships = await db.Set<PermissionGroupMemberEntity>()
         .AsNoTracking()
         .Where(m => m.TenantId == tenantKey
            && m.SubjectId == subjectId
            && (m.ExpiresAtUtcTicks == null || m.ExpiresAtUtcTicks > nowTicks))
         .ToListAsync(ct)
         .ConfigureAwait(false);

      var effectiveGroups = new HashSet<string>(StringComparer.Ordinal);

      if (directMemberships.Count > 0)
      {
         var frontier = new HashSet<string>(StringComparer.Ordinal);

         for (var i = 0; i < directMemberships.Count; i++)
         {
            var m = directMemberships[i];

            if (string.Equals(m.TenantId, tenantKey, StringComparison.Ordinal)
               && string.Equals(m.SubjectId, subjectId, StringComparison.Ordinal))
            {
               frontier.Add(m.GroupId);
            }
         }

         var groupMap = new Dictionary<string, PermissionGroupEntity>(StringComparer.Ordinal);
         var groupSet = db.Set<PermissionGroupEntity>();

         for (var hop = 0; hop <= MaxGroupHierarchyDepth && frontier.Count > 0; hop++)
         {
            var batchKeyHashes = new string[frontier.Count];
            var batchIdx = 0;

            foreach (var gid in frontier)
            {
               batchKeyHashes[batchIdx++] = PermissionEntityKeyHash.ForGroup(tenantKey, gid);
            }

            frontier.Clear();

            for (var offset = 0; offset < batchKeyHashes.Length; offset += SqlInClauseBatchSize)
            {
               var len = Math.Min(SqlInClauseBatchSize, batchKeyHashes.Length - offset);
               var chunk = offset == 0 && len == batchKeyHashes.Length
                  ? batchKeyHashes
                  : batchKeyHashes[offset..(offset + len)];

               var loadedRows = await groupSet
                  .AsNoTracking()
                  .Where(g => chunk.Contains(g.KeyHash))
                  .ToListAsync(ct)
                  .ConfigureAwait(false);

               for (var i = 0; i < loadedRows.Count; i++)
               {
                  var row = loadedRows[i];

                  if (!string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal))
                  {
                     continue;
                  }

                  groupMap[row.GroupId] = row;

                  if (!string.IsNullOrEmpty(row.ParentGroupId) && !groupMap.ContainsKey(row.ParentGroupId))
                  {
                     frontier.Add(row.ParentGroupId);
                  }
               }
            }
         }

         HashSet<string>? unmappedStillActive = null;
         List<string>? unmappedMemberKeys = null;

         for (var i = 0; i < directMemberships.Count; i++)
         {
            var m = directMemberships[i];

            if (string.Equals(m.TenantId, tenantKey, StringComparison.Ordinal)
               && string.Equals(m.SubjectId, subjectId, StringComparison.Ordinal)
               && !groupMap.ContainsKey(m.GroupId))
            {
               unmappedMemberKeys ??= new List<string>(4);
               unmappedMemberKeys.Add(m.KeyHash);
            }
         }

         if (unmappedMemberKeys is not null)
         {
            unmappedStillActive = new HashSet<string>(StringComparer.Ordinal);
            var keyArr = unmappedMemberKeys.ToArray();

            for (var offset = 0; offset < keyArr.Length; offset += SqlInClauseBatchSize)
            {
               var len = Math.Min(SqlInClauseBatchSize, keyArr.Length - offset);
               var chunk = offset == 0 && len == keyArr.Length ? keyArr : keyArr[offset..(offset + len)];

               var confirmed = await db.Set<PermissionGroupMemberEntity>()
                  .AsNoTracking()
                  .Where(m => chunk.Contains(m.KeyHash)
                     && (m.ExpiresAtUtcTicks == null || m.ExpiresAtUtcTicks > nowTicks))
                  .ToListAsync(ct)
                  .ConfigureAwait(false);

               for (var i = 0; i < confirmed.Count; i++)
               {
                  var row = confirmed[i];

                  if (string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal)
                     && string.Equals(row.SubjectId, subjectId, StringComparison.Ordinal))
                  {
                     unmappedStillActive.Add(row.GroupId);
                  }
               }
            }
         }

         HashSet<(string ChildId, string ParentId)>? unmappedParentStillActive = null;
         List<(string KeyHash, string ParentGroupId)>? childrenWithUnmappedParent = null;

         foreach (var row in groupMap.Values)
         {
            if (row.ParentGroupId is { Length: > 0 } parentId && !groupMap.ContainsKey(parentId))
            {
               childrenWithUnmappedParent ??= new List<(string KeyHash, string ParentGroupId)>(4);
               childrenWithUnmappedParent.Add((row.KeyHash, parentId));
            }
         }

         if (childrenWithUnmappedParent is not null)
         {
            var missingParentIds = new HashSet<string>(StringComparer.Ordinal);

            for (var i = 0; i < childrenWithUnmappedParent.Count; i++)
            {
               missingParentIds.Add(childrenWithUnmappedParent[i].ParentGroupId);
            }

            var missingParentKeyArr = new string[missingParentIds.Count];
            var pIdx = 0;

            foreach (var pid in missingParentIds)
            {
               missingParentKeyArr[pIdx++] = PermissionEntityKeyHash.ForGroup(tenantKey, pid);
            }

            for (var offset = 0; offset < missingParentKeyArr.Length; offset += SqlInClauseBatchSize)
            {
               var len = Math.Min(SqlInClauseBatchSize, missingParentKeyArr.Length - offset);
               var chunk = offset == 0 && len == missingParentKeyArr.Length
                  ? missingParentKeyArr
                  : missingParentKeyArr[offset..(offset + len)];

               var reloadedParents = await groupSet
                  .AsNoTracking()
                  .Where(g => chunk.Contains(g.KeyHash))
                  .ToListAsync(ct)
                  .ConfigureAwait(false);

               for (var i = 0; i < reloadedParents.Count; i++)
               {
                  var pRow = reloadedParents[i];

                  if (string.Equals(pRow.TenantId, tenantKey, StringComparison.Ordinal))
                  {
                     groupMap[pRow.GroupId] = pRow;
                  }
               }
            }

            var childKeyArr = new string[childrenWithUnmappedParent.Count];

            for (var i = 0; i < childrenWithUnmappedParent.Count; i++)
            {
               childKeyArr[i] = childrenWithUnmappedParent[i].KeyHash;
            }

            unmappedParentStillActive = [];

            for (var offset = 0; offset < childKeyArr.Length; offset += SqlInClauseBatchSize)
            {
               var len = Math.Min(SqlInClauseBatchSize, childKeyArr.Length - offset);
               var chunk = offset == 0 && len == childKeyArr.Length
                  ? childKeyArr
                  : childKeyArr[offset..(offset + len)];

               var confirmedChildren = await groupSet
                  .AsNoTracking()
                  .Where(g => chunk.Contains(g.KeyHash))
                  .ToListAsync(ct)
                  .ConfigureAwait(false);

               for (var i = 0; i < confirmedChildren.Count; i++)
               {
                  var freshChild = confirmedChildren[i];

                  if (string.Equals(freshChild.TenantId, tenantKey, StringComparison.Ordinal)
                     && !string.IsNullOrEmpty(freshChild.ParentGroupId)
                     && groupMap.TryGetValue(freshChild.GroupId, out var originalChild)
                     && string.Equals(originalChild.ParentGroupId, freshChild.ParentGroupId, StringComparison.Ordinal)
                     && !groupMap.ContainsKey(freshChild.ParentGroupId))
                  {
                     unmappedParentStillActive.Add((freshChild.GroupId, freshChild.ParentGroupId));
                  }
               }
            }
         }

         var queue = new Queue<(string GroupId, int Depth)>();

         for (var i = 0; i < directMemberships.Count; i++)
         {
            var m = directMemberships[i];

            if (!string.Equals(m.TenantId, tenantKey, StringComparison.Ordinal)
               || !string.Equals(m.SubjectId, subjectId, StringComparison.Ordinal))
            {
               continue;
            }

            if (groupMap.TryGetValue(m.GroupId, out var groupRow))
            {
               if (!string.IsNullOrEmpty(groupRow.ScopeKey) && !scopeSet.Contains(groupRow.ScopeKey))
               {
                  continue;
               }
            }
            else if (unmappedStillActive is null || !unmappedStillActive.Contains(m.GroupId))
            {
               continue;
            }

            if (effectiveGroups.Add(m.GroupId))
            {
               queue.Enqueue((m.GroupId, 0));
            }
         }

         while (queue.Count > 0)
         {
            var (currentId, depth) = queue.Dequeue();

            if (depth >= MaxGroupHierarchyDepth
               || !groupMap.TryGetValue(currentId, out var currentRow)
               || string.IsNullOrEmpty(currentRow.ParentGroupId))
            {
               continue;
            }

            var parentId = currentRow.ParentGroupId;

            if (groupMap.TryGetValue(parentId, out var parentRow))
            {
               if (!string.IsNullOrEmpty(parentRow.ScopeKey) && !scopeSet.Contains(parentRow.ScopeKey))
               {
                  continue;
               }
            }
            else if (unmappedParentStillActive is null || !unmappedParentStillActive.Contains((currentId, parentId)))
            {
               continue;
            }

            if (effectiveGroups.Add(parentId))
            {
               queue.Enqueue((parentId, depth + 1));
            }
         }
      }

      var groupIdList = effectiveGroups.ToArray();
      var assignmentSet = db.Set<PermissionRoleAssignmentEntity>();
      var assignments = new List<PermissionRoleAssignmentEntity>();

      for (var scopeOffset = 0; scopeOffset < scopeArray.Length; scopeOffset += SqlInClauseBatchSize)
      {
         var scopeLen = Math.Min(SqlInClauseBatchSize, scopeArray.Length - scopeOffset);
         var scopeChunk = scopeOffset == 0 && scopeLen == scopeArray.Length
            ? scopeArray
            : scopeArray[scopeOffset..(scopeOffset + scopeLen)];

         var subjectAssignments = await assignmentSet
            .AsNoTracking()
            .Where(a => a.TenantId == tenantKey
               && scopeChunk.Contains(a.ScopeKey)
               && (a.ExpiresAtUtcTicks == null || a.ExpiresAtUtcTicks > nowTicks)
               && a.PrincipalKind == (byte)PermissionPrincipalKind.Subject
               && a.PrincipalId == subjectId)
            .ToListAsync(ct)
            .ConfigureAwait(false);

         assignments.AddRange(subjectAssignments);

         for (var groupOffset = 0; groupOffset < groupIdList.Length; groupOffset += SqlInClauseBatchSize)
         {
            var groupLen = Math.Min(SqlInClauseBatchSize, groupIdList.Length - groupOffset);
            var groupChunk = groupOffset == 0 && groupLen == groupIdList.Length
               ? groupIdList
               : groupIdList[groupOffset..(groupOffset + groupLen)];

            var groupAssignments = await assignmentSet
               .AsNoTracking()
               .Where(a => a.TenantId == tenantKey
                  && scopeChunk.Contains(a.ScopeKey)
                  && (a.ExpiresAtUtcTicks == null || a.ExpiresAtUtcTicks > nowTicks)
                  && a.PrincipalKind == (byte)PermissionPrincipalKind.Group
                  && groupChunk.Contains(a.PrincipalId))
               .ToListAsync(ct)
               .ConfigureAwait(false);

            assignments.AddRange(groupAssignments);
         }
      }

      var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      for (var i = 0; i < assignments.Count; i++)
      {
         var a = assignments[i];

         if (!string.Equals(a.TenantId, tenantKey, StringComparison.Ordinal)
            || !scopeSet.Contains(a.ScopeKey))
         {
            continue;
         }

         var matches = a.PrincipalKind == (byte)PermissionPrincipalKind.Subject
            ? string.Equals(a.PrincipalId, subjectId, StringComparison.Ordinal)
            : effectiveGroups.Contains(a.PrincipalId);

         if (matches)
         {
            roles.Add(a.RoleName);
         }
      }

      return new ResolvedSubjectMemberships(
         groupIdList,
         roles.Count == 0 ? [] : [.. roles]);
   }

   private static async ValueTask ValidateHierarchyBoundsAsync(
      DbSet<PermissionGroupEntity> groupSet,
      string tenantKey,
      string groupId,
      string? normalizedParent,
      CancellationToken ct)
   {
      var upwardEdges = 0;

      if (normalizedParent is not null)
      {
         upwardEdges = 1;
         var cursor = normalizedParent;
         var seenAncestors = new HashSet<string>(StringComparer.Ordinal) { groupId };

         while (cursor is not null)
         {
            if (string.Equals(cursor, groupId, StringComparison.Ordinal))
            {
               throw new InvalidOperationException($"Circular group hierarchy detected involving '{groupId}'.");
            }

            if (!seenAncestors.Add(cursor))
            {
               throw new InvalidOperationException($"Circular group hierarchy detected involving '{groupId}'.");
            }

            var parentKeyHash = PermissionEntityKeyHash.ForGroup(tenantKey, cursor);
            var parentRow = await groupSet
               .AsNoTracking()
               .FirstOrDefaultAsync(g => g.KeyHash == parentKeyHash, ct)
               .ConfigureAwait(false);

            if (parentRow is null || string.IsNullOrEmpty(parentRow.ParentGroupId))
            {
               break;
            }

            cursor = parentRow.ParentGroupId;
            upwardEdges++;

            if (upwardEdges >= MaxGroupHierarchyDepth)
            {
               throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
            }
         }
      }

      var visitedDescendants = new HashSet<string>(StringComparer.Ordinal) { groupId };
      var frontier = new List<string> { groupId };
      var maxDescendantDepth = 0;

      while (frontier.Count > 0)
      {
         var batch = frontier.ToArray();
         var batchSet = new HashSet<string>(batch, StringComparer.Ordinal);
         frontier.Clear();

         for (var offset = 0; offset < batch.Length; offset += SqlInClauseBatchSize)
         {
            var len = Math.Min(SqlInClauseBatchSize, batch.Length - offset);
            var chunk = offset == 0 && len == batch.Length
               ? batch
               : batch[offset..(offset + len)];

            var children = await groupSet
               .AsNoTracking()
               .Where(g => g.TenantId == tenantKey && g.ParentGroupId != null && chunk.Contains(g.ParentGroupId))
               .ToListAsync(ct)
               .ConfigureAwait(false);

            for (var i = 0; i < children.Count; i++)
            {
               var child = children[i];

               if (!string.Equals(child.TenantId, tenantKey, StringComparison.Ordinal)
                  || child.ParentGroupId is null
                  || !batchSet.Contains(child.ParentGroupId))
               {
                  continue;
               }

               if (normalizedParent is not null && string.Equals(child.GroupId, normalizedParent, StringComparison.Ordinal))
               {
                  throw new InvalidOperationException($"Circular group hierarchy detected involving '{groupId}'.");
               }

               if (visitedDescendants.Add(child.GroupId))
               {
                  frontier.Add(child.GroupId);
               }
            }
         }

         if (frontier.Count > 0)
         {
            maxDescendantDepth++;

            if (upwardEdges + 1 + maxDescendantDepth > MaxGroupHierarchyDepth)
            {
               throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
            }
         }
      }

      if (upwardEdges + 1 + maxDescendantDepth > MaxGroupHierarchyDepth)
      {
         throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
      }
   }

   private async ValueTask<string?> CheckPostCommitHierarchyViolationAsync(
      string tenantKey,
      string groupId,
      string startParentId,
      CancellationToken ct)
   {
      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var groupSet = db.Set<PermissionGroupEntity>();

      try
      {
         await ValidateHierarchyBoundsAsync(groupSet, tenantKey, groupId, startParentId, ct).ConfigureAwait(false);
         return null;
      }
      catch (InvalidOperationException ex)
      {
         return ex.Message;
      }
   }

   private async ValueTask RollbackGroupUpsertAsync(
      string keyHash,
      string tenantKey,
      string groupId,
      bool wasNew,
      string writtenDisplayName,
      string writtenScopeKey,
      string writtenParent,
      string? previousDisplayName,
      string? previousScopeKey,
      string? previousParent,
      string postCommitViolation)
   {
      Exception? lastRollbackException = null;

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         try
         {
            await using var rollbackDb = await _contextFactory.CreateDbContextAsync(CancellationToken.None).ConfigureAwait(false);
            var set = rollbackDb.Set<PermissionGroupEntity>();
            var current = await set.FindAsync([keyHash], CancellationToken.None).ConfigureAwait(false);

            if (current is null)
            {
               return;
            }

            EnsureGroupEntityMatches(current, tenantKey, groupId);

            if (!string.Equals(current.ParentGroupId, writtenParent, StringComparison.Ordinal))
            {
               return;
            }

            if (wasNew)
            {
               set.Remove(current);
            }
            else
            {
               if (string.Equals(current.DisplayName, writtenDisplayName, StringComparison.Ordinal))
               {
                  current.DisplayName = previousDisplayName!;
               }

               if (string.Equals(current.ScopeKey, writtenScopeKey, StringComparison.Ordinal))
               {
                  current.ScopeKey = previousScopeKey!;
               }

               current.ParentGroupId = previousParent;
            }

            await rollbackDb.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
            return;
         }
         catch (DbUpdateConcurrencyException ex) when (attempt < MaxUpsertConflictRetries - 1)
         {
            lastRollbackException = ex;
         }
         catch (Exception ex)
         {
            lastRollbackException = ex;
            break;
         }
      }

      throw new InvalidOperationException(
         $"{postCommitViolation} Compensating rollback of group '{groupId}' also failed.",
         lastRollbackException);
   }

   private async ValueTask AssignRoleCoreAsync(
      PermissionPrincipalKind kind,
      string principalId,
      string roleName,
      string? tenantId,
      PermissionScope scope,
      DateTimeOffset? expiresAtUtc,
      CancellationToken ct)
   {
      ValidateIdentifier(principalId, nameof(principalId));
      var (trimmedRole, normalizedRole) = ValidateRoleName(roleName);
      var tenantKey = NormalizeTenant(tenantId);

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Role assignment expiry must be in the future.");
      }

      var scopeKey = scope.Value;
      var kindByte = (byte)kind;
      long? expTicks = expiresAtUtc?.UtcTicks;
      var keyHash = PermissionEntityKeyHash.ForRoleAssignment(tenantKey, kindByte, principalId, scopeKey, normalizedRole);
      var lockHierarchy = kind == PermissionPrincipalKind.Group;

      if (lockHierarchy)
      {
         await _hierarchyGate.EnterAsync(this, ct).ConfigureAwait(false);
      }

      try
      {
         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var set = db.Set<PermissionRoleAssignmentEntity>();
            var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (existing is null)
            {
               set.Add(new PermissionRoleAssignmentEntity
               {
                  KeyHash = keyHash,
                  TenantId = tenantKey,
                  PrincipalKind = kindByte,
                  PrincipalId = principalId,
                  ScopeKey = scopeKey,
                  RoleName = trimmedRole,
                  NormalizedRoleName = normalizedRole,
                  AssignedAtUtcTicks = now.UtcTicks,
                  ExpiresAtUtcTicks = expTicks
               });
            }
            else
            {
               EnsureRoleAssignmentEntityMatches(existing, tenantKey, kindByte, principalId, scopeKey, normalizedRole);
               existing.RoleName = trimmedRole;
               existing.AssignedAtUtcTicks = now.UtcTicks;
               existing.ExpiresAtUtcTicks = expTicks;
            }

            try
            {
               await db.SaveChangesAsync(ct).ConfigureAwait(false);
               return;
            }
            catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
         }
      }
      finally
      {
         if (lockHierarchy)
         {
            _hierarchyGate.Exit();
         }
      }
   }

   private async ValueTask<bool> RevokeRoleCoreAsync(
      PermissionPrincipalKind kind,
      string principalId,
      string roleName,
      string? tenantId,
      PermissionScope scope,
      CancellationToken ct)
   {
      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(principalId)
         || string.IsNullOrWhiteSpace(roleName)
         || PermissionEntityKeyHash.HasUnpairedSurrogates(principalId.AsSpan())
         || PermissionEntityKeyHash.HasUnpairedSurrogates(roleName.AsSpan()))
      {
         return false;
      }

      var normalizedRole = PermissionEntityKeyHash.NormalizeRoleNameOrdinalIgnoreCase(roleName.Trim());
      var scopeKey = scope.Value;
      var kindByte = (byte)kind;
      var keyHash = PermissionEntityKeyHash.ForRoleAssignment(tenantKey, kindByte, principalId, scopeKey, normalizedRole);

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<PermissionRoleAssignmentEntity>();
         var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

         if (existing is null)
         {
            return false;
         }

         EnsureRoleAssignmentEntityMatches(existing, tenantKey, kindByte, principalId, scopeKey, normalizedRole);
         set.Remove(existing);

         try
         {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return true;
         }
         catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
         {
            continue;
         }
         catch (DbUpdateConcurrencyException)
         {
            return false;
         }
      }

      return false;
   }

   /// <summary>Disposes internal synchronization resources held by this store.</summary>
   public void Dispose()
      => _hierarchyGate.Dispose();

   private static async ValueTask<IDbContextTransaction?> TryBeginTransactionAsync(DbContext db, CancellationToken ct)
   {
      if (db.Database.CurrentTransaction is not null
         || string.Equals(db.Database.ProviderName, "Microsoft.EntityFrameworkCore.InMemory", StringComparison.Ordinal))
      {
         return null;
      }

      try
      {
         return await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
      }
      catch (NotSupportedException)
      {
         return null;
      }
   }

   private static PermissionGroupInfo ToInfo(PermissionGroupEntity row)
      => new(
         row.GroupId,
         row.DisplayName,
         string.IsNullOrEmpty(row.TenantId) ? null : row.TenantId,
         string.IsNullOrEmpty(row.ScopeKey) ? PermissionScope.Global : PermissionScope.Parse(row.ScopeKey, CultureInfo.InvariantCulture),
         row.ParentGroupId,
         new DateTimeOffset(row.CreatedAtUtcTicks, TimeSpan.Zero));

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
   {
      if (string.IsNullOrEmpty(tenantId))
      {
         return string.Empty;
      }

      ValidateIdentifier(tenantId, nameof(tenantId));
      return tenantId;
   }

   private static string ValidateDisplayName(string displayName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
      var trimmed = displayName.Trim();

      if (trimmed.Length > MaxDisplayNameLength)
      {
         throw new ArgumentException($"Display name exceeds {MaxDisplayNameLength} characters.", nameof(displayName));
      }

      for (var i = 0; i < trimmed.Length; i++)
      {
         if (char.IsControl(trimmed[i]))
         {
            throw new ArgumentException("Display name cannot contain control characters.", nameof(displayName));
         }
      }

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(trimmed.AsSpan()))
      {
         throw new ArgumentException("Display name cannot contain unpaired UTF-16 surrogates.", nameof(displayName));
      }

      return trimmed;
   }

   private static (string TrimmedRole, string NormalizedRole) ValidateRoleName(string roleName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(roleName);
      var trimmed = roleName.Trim();
      ValidateIdentifier(trimmed, nameof(roleName));
      var normalized = PermissionEntityKeyHash.NormalizeRoleNameOrdinalIgnoreCase(trimmed);

      if (normalized.Length > 128)
      {
         throw new ArgumentException("Normalized role name exceeds 128 characters.", nameof(roleName));
      }

      return (trimmed, normalized);
   }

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

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(value.AsSpan()))
      {
         throw new ArgumentException("Identifier cannot contain unpaired UTF-16 surrogates.", paramName);
      }
   }

   private static void EnsureGroupEntityMatches(PermissionGroupEntity entity, string tenantKey, string groupId)
   {
      if (!string.Equals(entity.TenantId, tenantKey, StringComparison.Ordinal)
         || !string.Equals(entity.GroupId, groupId, StringComparison.Ordinal))
      {
         throw new InvalidOperationException("Persisted group entity key mismatch detected.");
      }
   }

   private static void EnsureGroupMemberEntityMatches(
      PermissionGroupMemberEntity entity,
      string tenantKey,
      string groupId,
      string subjectId)
   {
      if (!string.Equals(entity.TenantId, tenantKey, StringComparison.Ordinal)
         || !string.Equals(entity.GroupId, groupId, StringComparison.Ordinal)
         || !string.Equals(entity.SubjectId, subjectId, StringComparison.Ordinal))
      {
         throw new InvalidOperationException("Persisted group membership entity key mismatch detected.");
      }
   }

   private static void EnsureRoleAssignmentEntityMatches(
      PermissionRoleAssignmentEntity entity,
      string tenantKey,
      byte principalKind,
      string principalId,
      string scopeKey,
      string normalizedRole)
   {
      if (!string.Equals(entity.TenantId, tenantKey, StringComparison.Ordinal)
         || entity.PrincipalKind != principalKind
         || !string.Equals(entity.PrincipalId, principalId, StringComparison.Ordinal)
         || !string.Equals(entity.ScopeKey, scopeKey, StringComparison.Ordinal)
         || !string.Equals(entity.NormalizedRoleName, normalizedRole, StringComparison.Ordinal))
      {
         throw new InvalidOperationException("Persisted role assignment entity key mismatch detected.");
      }
   }
}
