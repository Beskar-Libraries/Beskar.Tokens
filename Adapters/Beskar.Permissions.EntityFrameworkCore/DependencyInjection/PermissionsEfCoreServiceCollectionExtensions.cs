using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.DependencyInjection;
using Beskar.Permissions.EntityFrameworkCore.Stores;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Permissions.EntityFrameworkCore.DependencyInjection;

/// <summary>
/// C# 14 dependency injection extensions wiring EF Core backed role, membership, override, and step-up MFA elevation stores into <c>Beskar.Permissions</c>.
/// </summary>
public static class PermissionsEfCoreServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Registers <see cref="EfCorePermissionMembershipStore{TDbContext}"/> as the shared <see cref="IPermissionMembershipStore"/>
      /// and <see cref="EfCoreMfaElevationStore{TDbContext}"/> as the shared <see cref="IMfaElevationStore"/>
      /// across all modular <c>[PermissionSet]</c> domains.
      /// </summary>
      public IServiceCollection UseBeskarPermissionsMembershipEntityFrameworkCore<TDbContext>()
         where TDbContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(services);

         services.TryAddSingleton(TimeProvider.System);
         services.Replace(ServiceDescriptor.Singleton<EfCorePermissionMembershipStore<TDbContext>>(static sp =>
            new EfCorePermissionMembershipStore<TDbContext>(
               sp.GetRequiredService<IDbContextFactory<TDbContext>>(),
               sp.GetService<TimeProvider>(),
               sp.GetServices<IPermissionGroupDeletionHandler>())));
         services.Replace(ServiceDescriptor.Singleton<IPermissionMembershipStore>(static sp =>
            sp.GetRequiredService<EfCorePermissionMembershipStore<TDbContext>>()));
         services.Replace(ServiceDescriptor.Singleton<EfCoreMfaElevationStore<TDbContext>>(static sp =>
            new EfCoreMfaElevationStore<TDbContext>(
               sp.GetRequiredService<IDbContextFactory<TDbContext>>(),
               sp.GetService<TimeProvider>())));
         services.Replace(ServiceDescriptor.Singleton<IMfaElevationStore>(static sp =>
            sp.GetRequiredService<EfCoreMfaElevationStore<TDbContext>>()));

         return services;
      }

      /// <summary>
      /// Registers a compiled permission set backed by EF Core (<see cref="EfCoreRolePermissionStore{TMask, TDbContext}"/>,
      /// <see cref="EfCoreSubjectPermissionOverrideStore{TMask, TDbContext}"/>, <see cref="PermissionPolicyEngine{TMask}"/>,
      /// and <see cref="IScopedPermissionEvaluator{TMask}"/>).
      /// </summary>
      public IServiceCollection AddBeskarPermissionSetEntityFrameworkCore<TMask, TCatalog, TDbContext>(
         string? permissionSetName = null,
         bool auditAllowedChecks = false)
         where TMask : struct, IPermissionMask<TMask>
         where TCatalog : class, IPermissionCatalog<TMask>, new()
         where TDbContext : DbContext
      {
         ArgumentNullException.ThrowIfNull(services);

         services.UseBeskarPermissionsMembershipEntityFrameworkCore<TDbContext>();
         services.TryAddSingleton<IPermissionCatalog<TMask>>(static _ => new TCatalog());

         services.Replace(ServiceDescriptor.Singleton<EfCoreRolePermissionStore<TMask, TDbContext>>(sp =>
            new EfCoreRolePermissionStore<TMask, TDbContext>(
               sp.GetRequiredService<IDbContextFactory<TDbContext>>(),
               sp.GetRequiredService<IPermissionCatalog<TMask>>(),
               permissionSetName,
               sp.GetService<TimeProvider>())));
         services.Replace(ServiceDescriptor.Singleton<IRolePermissionStore<TMask>>(static sp =>
            sp.GetRequiredService<EfCoreRolePermissionStore<TMask, TDbContext>>()));

         services.Replace(ServiceDescriptor.Singleton<EfCoreSubjectPermissionOverrideStore<TMask, TDbContext>>(sp =>
            new EfCoreSubjectPermissionOverrideStore<TMask, TDbContext>(
               sp.GetRequiredService<IDbContextFactory<TDbContext>>(),
               permissionSetName,
               sp.GetService<TimeProvider>())));
         services.Replace(ServiceDescriptor.Singleton<ISubjectPermissionOverrideStore<TMask>>(static sp =>
            sp.GetRequiredService<EfCoreSubjectPermissionOverrideStore<TMask, TDbContext>>()));
         services.RegisterPermissionGroupDeletionHandler<TMask>();

         services.Replace(ServiceDescriptor.Singleton<PermissionPolicyEngine<TMask>>(sp =>
            new PermissionPolicyEngine<TMask>(
               sp.GetRequiredService<IPermissionCatalog<TMask>>(),
               sp.GetService<TimeProvider>(),
               sp.GetService<IPermissionAuditObserver>(),
               auditAllowedChecks)));

         services.Replace(ServiceDescriptor.Singleton<IScopedPermissionEvaluator<TMask>>(static sp =>
            new ScopedPermissionEvaluator<TMask>(
               sp.GetRequiredService<PermissionPolicyEngine<TMask>>(),
               sp.GetRequiredService<IRolePermissionStore<TMask>>(),
               sp.GetService<IPermissionMembershipStore>(),
               sp.GetService<ISubjectPermissionOverrideStore<TMask>>(),
               sp.GetService<IMfaElevationStore>())));

         return services;
      }
   }
}
