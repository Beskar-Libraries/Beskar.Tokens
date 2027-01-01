using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Runtime/database store holding per-subject and per-group permission bitmask overrides (additional grants and explicit denies)
/// scoped to global, organization, team, or project levels with optional just-in-time expiration.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public interface ISubjectPermissionOverrideStore<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets a monotonically increasing revision counter incremented whenever overrides change.</summary>
   public long Revision { get; }

   /// <summary>Sets or replaces a per-subject permission override at <paramref name="scope"/> with optional expiration.</summary>
   public ValueTask SetSubjectOverrideAsync(
      string subjectId,
      TMask additionalGrants,
      TMask explicitDenies = default,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      string? reason = null,
      CancellationToken ct = default);

   /// <summary>Removes a per-subject permission override at <paramref name="scope"/>.</summary>
   public ValueTask<bool> RemoveSubjectOverrideAsync(
      string subjectId,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default);

   /// <summary>Sets or replaces a per-group/team permission override at <paramref name="scope"/> with optional expiration.</summary>
   public ValueTask SetGroupOverrideAsync(
      string groupId,
      TMask additionalGrants,
      TMask explicitDenies = default,
      string? tenantId = null,
      PermissionScope scope = default,
      DateTimeOffset? expiresAtUtc = null,
      string? reason = null,
      CancellationToken ct = default);

   /// <summary>Removes a per-group/team permission override at <paramref name="scope"/>.</summary>
   public ValueTask<bool> RemoveGroupOverrideAsync(
      string groupId,
      string? tenantId = null,
      PermissionScope scope = default,
      CancellationToken ct = default);

   /// <summary>Removes all per-group/team permission overrides for <paramref name="groupId"/> in <paramref name="tenantId"/> across every scope.</summary>
   public ValueTask<int> RemoveAllGroupOverridesAsync(
      string groupId,
      string? tenantId = null,
      CancellationToken ct = default);

   /// <summary>
   /// Resolves the aggregated active (non-expired) additional grants and explicit denies for <paramref name="subjectId"/>
   /// and all of its <paramref name="groupIds"/> across <paramref name="scopeHierarchy"/>.
   /// </summary>
   public ValueTask<PermissionOverrideResolution<TMask>> ResolveOverridesAsync(
      string subjectId,
      ReadOnlyMemory<string> groupIds,
      string? tenantId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default);
}
