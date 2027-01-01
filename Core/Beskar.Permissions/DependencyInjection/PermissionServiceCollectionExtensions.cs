using Beskar.Permissions.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Permissions.DependencyInjection;

/// <summary>
/// Dependency injection registration extensions for <c>Beskar.Permissions</c> using closed-generic, NativeAOT-safe registrations.
/// </summary>
public static class PermissionServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Registers a compiled permission set catalog, thread-safe role store, shared membership store,
      /// per-subject/group override store, <see cref="PermissionPolicyEngine{TMask}"/>, and <see cref="IScopedPermissionEvaluator{TMask}"/>
      /// without reflection or open-generic struct activation.
      /// </summary>
      public IServiceCollection AddBeskarPermissionSet<TMask, TCatalog>(bool auditAllowedChecks = false)
         where TMask : struct, IPermissionMask<TMask>
         where TCatalog : class, IPermissionCatalog<TMask>, new()
      {
         ArgumentNullException.ThrowIfNull(services);

         services.TryAddSingleton(TimeProvider.System);
         services.TryAddSingleton<IPermissionMembershipStore>(static sp =>
            new InMemoryPermissionMembershipStore(
               sp.GetService<TimeProvider>(),
               sp.GetServices<IPermissionGroupDeletionHandler>()));
         services.TryAddSingleton<IMfaElevationStore>(static sp =>
            new InMemoryMfaElevationStore(sp.GetService<TimeProvider>()));
         services.TryAddSingleton<IPermissionCatalog<TMask>>(static _ => new TCatalog());
         services.TryAddSingleton<IRolePermissionStore<TMask>>(static sp =>
            new InMemoryRolePermissionStore<TMask>(sp.GetRequiredService<IPermissionCatalog<TMask>>()));
         services.TryAddSingleton<ISubjectPermissionOverrideStore<TMask>>(static sp =>
            new InMemorySubjectPermissionOverrideStore<TMask>(sp.GetService<TimeProvider>()));
         services.RegisterPermissionGroupDeletionHandler<TMask>();
         services.TryAddSingleton<PermissionPolicyEngine<TMask>>(sp =>
            new PermissionPolicyEngine<TMask>(
               sp.GetRequiredService<IPermissionCatalog<TMask>>(),
               sp.GetService<TimeProvider>(),
               sp.GetService<IPermissionAuditObserver>(),
               auditAllowedChecks));
         services.TryAddSingleton<IScopedPermissionEvaluator<TMask>>(static sp =>
            new ScopedPermissionEvaluator<TMask>(
               sp.GetRequiredService<PermissionPolicyEngine<TMask>>(),
               sp.GetRequiredService<IRolePermissionStore<TMask>>(),
               sp.GetService<IPermissionMembershipStore>(),
               sp.GetService<ISubjectPermissionOverrideStore<TMask>>(),
               sp.GetService<IMfaElevationStore>()));

         return services;
      }

      /// <summary>
      /// Registers <see cref="ISubjectPermissionOverrideStore{TMask}"/> as a deduplicated <see cref="IPermissionGroupDeletionHandler"/>
      /// so group deletions automatically remove orphaned group overrides for <typeparamref name="TMask"/>.
      /// </summary>
      public IServiceCollection RegisterPermissionGroupDeletionHandler<TMask>()
         where TMask : struct, IPermissionMask<TMask>
      {
         ArgumentNullException.ThrowIfNull(services);

         for (var i = 0; i < services.Count; i++)
         {
            var descriptor = services[i];

            if (descriptor.ServiceType == typeof(IPermissionGroupDeletionHandler)
               && ReferenceEquals(descriptor.ImplementationFactory, OverrideStoreGroupDeletionHandler<TMask>.Factory))
            {
               return services;
            }
         }

         services.AddSingleton(
            typeof(IPermissionGroupDeletionHandler),
            OverrideStoreGroupDeletionHandler<TMask>.Factory);

         return services;
      }
   }
}
