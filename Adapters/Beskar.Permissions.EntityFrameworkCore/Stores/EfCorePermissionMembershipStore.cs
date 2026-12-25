using System.Globalization;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore.Stores;

/// <summary>
/// Entity Framework Core backed <see cref="IPermissionMembershipStore"/> persisting teams, nested groups,
/// project-local groups, member assignments, and scoped subject/group role bindings across any EF Core provider.
/// </summary>
/// <typeparam name="TDbContext">The EF Core <see cref="DbContext"/> hosting the Beskar permissions model.</typeparam>
public sealed class EfCorePermissionMembershipStore<TDbContext> : IPermissionMembershipStore
   where TDbContext : DbContext
{
   private const int MaxGroupHierarchyDepth = 32;

   private readonly IDbContextFactory<TDbContext> _contextFactory;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="EfCorePermissionMembershipStore{TDbContext}"/>.</summary>
   public EfCorePermissionMembershipStore(
      IDbContextFactory<TDbContext> contextFactory,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(contextFactory);
      _contextFactory = contextFactory;
      _timeProvider = timeProvider ?? TimeProvider.System;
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
      ArgumentException.ThrowIfNullOrWhiteSpace(displayName);

      var normalizedParent = string.IsNullOrEmpty(parentGroupId) ? null : parentGroupId;

      if (normalizedParent is not null)
      {
         ValidateIdentifier(normalizedParent, nameof(parentGroupId));

         if (string.Equals(groupId, normalizedParent, StringComparison.Ordinal))
         {
            throw new InvalidOperationException($"Group '{groupId}' cannot be its own parent.");
         }
      }

      var tenantKey = NormalizeTenant(tenantId);
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var groupSet = db.Set<PermissionGroupEntity>();

      if (normalizedParent is not null)
      {
         var tenantGroups = await groupSet
            .AsNoTracking()
            .Where(g => g.TenantId == tenantKey)
            .ToListAsync(ct)
            .ConfigureAwait(false);

         var parentLookup = new Dictionary<string, string?>(StringComparer.Ordinal);

         for (var i = 0; i < tenantGroups.Count; i++)
         {
            if (string.Equals(tenantGroups[i].TenantId, tenantKey, StringComparison.Ordinal))
            {
               parentLookup[tenantGroups[i].GroupId] = tenantGroups[i].ParentGroupId;
            }
         }

         var cursor = normalizedParent;
         var depth = 0;

         while (cursor is not null && depth < MaxGroupHierarchyDepth)
         {
            if (string.Equals(cursor, groupId, StringComparison.Ordinal))
            {
               throw new InvalidOperationException($"Circular group hierarchy detected involving '{groupId}'.");
            }

            if (!parentLookup.TryGetValue(cursor, out var nextParent))
            {
               break;
            }

            cursor = nextParent;
            depth++;
         }

         if (depth >= MaxGroupHierarchyDepth)
         {
            throw new InvalidOperationException($"Group hierarchy depth exceeds maximum of {MaxGroupHierarchyDepth}.");
         }
      }

      var existingRows = await groupSet
         .Where(g => g.TenantId == tenantKey && g.GroupId == groupId)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingGroup(existingRows, tenantKey, groupId);

      if (existing is null)
      {
         groupSet.Add(new PermissionGroupEntity
         {
            TenantId = tenantKey,
            GroupId = groupId,
            DisplayName = displayName.Trim(),
            ScopeKey = scope.Value,
            ParentGroupId = normalizedParent,
            CreatedAtUtcTicks = nowTicks
         });
      }
      else
      {
         existing.DisplayName = displayName.Trim();
         existing.ScopeKey = scope.Value;
         existing.ParentGroupId = normalizedParent;
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<bool> DeleteGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(groupId))
      {
         return false;
      }

      var tenantKey = NormalizeTenant(tenantId);

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var groupSet = db.Set<PermissionGroupEntity>();
      var existingRows = await groupSet
         .Where(g => g.TenantId == tenantKey && g.GroupId == groupId)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingGroup(existingRows, tenantKey, groupId);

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
         }
      }

      if (existing is not null)
      {
         groupSet.Remove(existing);
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);
      return existing is not null;
   }

   /// <inheritdoc />
   public async ValueTask<PermissionGroupInfo?> GetGroupAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(groupId))
      {
         return null;
      }

      var tenantKey = NormalizeTenant(tenantId);

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var rows = await db.Set<PermissionGroupEntity>()
         .AsNoTracking()
         .Where(g => g.TenantId == tenantKey && g.GroupId == groupId)
         .ToListAsync(ct)
         .ConfigureAwait(false);

      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].GroupId, groupId, StringComparison.Ordinal))
         {
            return ToInfo(rows[i]);
         }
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

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Membership expiry must be in the future.");
      }

      var tenantKey = NormalizeTenant(tenantId);
      long? expTicks = expiresAtUtc?.UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<PermissionGroupMemberEntity>();
      var existingRows = await set
         .Where(m => m.TenantId == tenantKey && m.GroupId == groupId && m.SubjectId == subjectId)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingMember(existingRows, tenantKey, groupId, subjectId);

      if (existing is null)
      {
         set.Add(new PermissionGroupMemberEntity
         {
            TenantId = tenantKey,
            GroupId = groupId,
            SubjectId = subjectId,
            AddedAtUtcTicks = now.UtcTicks,
            ExpiresAtUtcTicks = expTicks
         });
      }
      else
      {
         existing.AddedAtUtcTicks = now.UtcTicks;
         existing.ExpiresAtUtcTicks = expTicks;
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<bool> RemoveMemberFromGroupAsync(
      string groupId,
      string subjectId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(groupId) || string.IsNullOrWhiteSpace(subjectId))
      {
         return false;
      }

      var tenantKey = NormalizeTenant(tenantId);

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<PermissionGroupMemberEntity>();
      var existingRows = await set
         .Where(m => m.TenantId == tenantKey && m.GroupId == groupId && m.SubjectId == subjectId)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingMember(existingRows, tenantKey, groupId, subjectId);

      if (existing is null)
      {
         return false;
      }

      set.Remove(existing);
      await db.SaveChangesAsync(ct).ConfigureAwait(false);
      return true;
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyList<string>> ListGroupMembersAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(groupId))
      {
         return [];
      }

      var tenantKey = NormalizeTenant(tenantId);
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
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return ResolvedSubjectMemberships.Empty;
      }

      var tenantKey = NormalizeTenant(tenantId);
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
         var tenantGroups = await db.Set<PermissionGroupEntity>()
            .AsNoTracking()
            .Where(g => g.TenantId == tenantKey)
            .ToListAsync(ct)
            .ConfigureAwait(false);

         var groupMap = new Dictionary<string, PermissionGroupEntity>(StringComparer.Ordinal);

         for (var i = 0; i < tenantGroups.Count; i++)
         {
            if (string.Equals(tenantGroups[i].TenantId, tenantKey, StringComparison.Ordinal))
            {
               groupMap[tenantGroups[i].GroupId] = tenantGroups[i];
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

            if (groupMap.TryGetValue(m.GroupId, out var groupRow)
               && !string.IsNullOrEmpty(groupRow.ScopeKey)
               && !scopeSet.Contains(groupRow.ScopeKey))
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

            if (groupMap.TryGetValue(parentId, out var parentRow)
               && !string.IsNullOrEmpty(parentRow.ScopeKey)
               && !scopeSet.Contains(parentRow.ScopeKey))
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
      var assignments = await db.Set<PermissionRoleAssignmentEntity>()
         .AsNoTracking()
         .Where(a => a.TenantId == tenantKey
            && scopeArray.Contains(a.ScopeKey)
            && (a.ExpiresAtUtcTicks == null || a.ExpiresAtUtcTicks > nowTicks)
            && ((a.PrincipalKind == (byte)PermissionPrincipalKind.Subject && a.PrincipalId == subjectId)
               || (groupIdList.Length > 0 && a.PrincipalKind == (byte)PermissionPrincipalKind.Group && groupIdList.Contains(a.PrincipalId))))
         .ToListAsync(ct)
         .ConfigureAwait(false);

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
      ValidateIdentifier(roleName, nameof(roleName));

      var now = _timeProvider.GetUtcNow();

      if (expiresAtUtc.HasValue && expiresAtUtc.Value <= now)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresAtUtc), "Role assignment expiry must be in the future.");
      }

      var tenantKey = NormalizeTenant(tenantId);
      var trimmedRole = roleName.Trim();
      var normalizedRole = trimmedRole.ToUpperInvariant();
      var scopeKey = scope.Value;
      var kindByte = (byte)kind;
      long? expTicks = expiresAtUtc?.UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<PermissionRoleAssignmentEntity>();
      var existingRows = await set
         .Where(a => a.TenantId == tenantKey
            && a.PrincipalKind == kindByte
            && a.PrincipalId == principalId
            && a.ScopeKey == scopeKey
            && a.NormalizedRoleName == normalizedRole)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingAssignment(existingRows, tenantKey, principalId, scopeKey, normalizedRole);

      if (existing is null)
      {
         set.Add(new PermissionRoleAssignmentEntity
         {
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
         existing.RoleName = trimmedRole;
         existing.AssignedAtUtcTicks = now.UtcTicks;
         existing.ExpiresAtUtcTicks = expTicks;
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);
   }

   private async ValueTask<bool> RevokeRoleCoreAsync(
      PermissionPrincipalKind kind,
      string principalId,
      string roleName,
      string? tenantId,
      PermissionScope scope,
      CancellationToken ct)
   {
      if (string.IsNullOrWhiteSpace(principalId) || string.IsNullOrWhiteSpace(roleName))
      {
         return false;
      }

      var tenantKey = NormalizeTenant(tenantId);
      var normalizedRole = roleName.Trim().ToUpperInvariant();
      var scopeKey = scope.Value;
      var kindByte = (byte)kind;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<PermissionRoleAssignmentEntity>();
      var existingRows = await set
         .Where(a => a.TenantId == tenantKey
            && a.PrincipalKind == kindByte
            && a.PrincipalId == principalId
            && a.ScopeKey == scopeKey
            && a.NormalizedRoleName == normalizedRole)
         .ToListAsync(ct)
         .ConfigureAwait(false);
      var existing = FindMatchingAssignment(existingRows, tenantKey, principalId, scopeKey, normalizedRole);

      if (existing is null)
      {
         return false;
      }

      set.Remove(existing);
      await db.SaveChangesAsync(ct).ConfigureAwait(false);
      return true;
   }

   private static PermissionGroupEntity? FindMatchingGroup(List<PermissionGroupEntity> rows, string tenantKey, string groupId)
   {
      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].GroupId, groupId, StringComparison.Ordinal))
         {
            return rows[i];
         }
      }

      return null;
   }

   private static PermissionGroupMemberEntity? FindMatchingMember(List<PermissionGroupMemberEntity> rows, string tenantKey, string groupId, string subjectId)
   {
      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].GroupId, groupId, StringComparison.Ordinal)
            && string.Equals(rows[i].SubjectId, subjectId, StringComparison.Ordinal))
         {
            return rows[i];
         }
      }

      return null;
   }

   private static PermissionRoleAssignmentEntity? FindMatchingAssignment(
      List<PermissionRoleAssignmentEntity> rows,
      string tenantKey,
      string principalId,
      string scopeKey,
      string normalizedRole)
   {
      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].PrincipalId, principalId, StringComparison.Ordinal)
            && string.Equals(rows[i].ScopeKey, scopeKey, StringComparison.Ordinal)
            && string.Equals(rows[i].NormalizedRoleName, normalizedRole, StringComparison.Ordinal))
         {
            return rows[i];
         }
      }

      return null;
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
}
