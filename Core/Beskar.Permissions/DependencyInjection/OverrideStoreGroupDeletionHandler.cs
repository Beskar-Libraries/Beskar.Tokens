using Beskar.Permissions.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Permissions.DependencyInjection;

internal sealed class OverrideStoreGroupDeletionHandler<TMask> : IPermissionGroupDeletionHandler
   where TMask : struct, IPermissionMask<TMask>
{
   internal static readonly Func<IServiceProvider, object> Factory = static sp =>
      new OverrideStoreGroupDeletionHandler<TMask>(sp.GetRequiredService<ISubjectPermissionOverrideStore<TMask>>());

   private readonly ISubjectPermissionOverrideStore<TMask> _overrideStore;

   internal OverrideStoreGroupDeletionHandler(ISubjectPermissionOverrideStore<TMask> overrideStore)
   {
      _overrideStore = overrideStore;
   }

   public ValueTask<int> OnGroupDeletedAsync(string groupId, string? tenantId = null, CancellationToken ct = default)
      => _overrideStore.RemoveAllGroupOverridesAsync(groupId, tenantId, ct);
}
