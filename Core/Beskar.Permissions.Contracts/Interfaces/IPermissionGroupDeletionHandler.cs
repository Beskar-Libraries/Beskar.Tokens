namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Domain-agnostic cleanup hook invoked when a permission group is deleted so associated stores
/// (such as per-domain permission override stores) can remove orphaned group state atomically.
/// </summary>
public interface IPermissionGroupDeletionHandler
{
   /// <summary>Removes all state associated with <paramref name="groupId"/> in <paramref name="tenantId"/> across all scopes.</summary>
   public ValueTask<int> OnGroupDeletedAsync(string groupId, string? tenantId = null, CancellationToken ct = default);
}
