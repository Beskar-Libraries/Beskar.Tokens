using Beskar.Audit.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Tokens.Audit.DependencyInjection;

/// <summary>
/// Dependency injection extensions connecting <c>Beskar.Tokens</c> and <c>Beskar.Permissions</c> to <c>Beskar.Audit</c>.
/// </summary>
public static class TokenAuditServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>Registers <see cref="BeskarTokensAuditSink"/> as both <see cref="ITokenAuditSink"/> and <see cref="IPermissionAuditObserver"/>.</summary>
      public IServiceCollection AddBeskarTokensAudit(TokenAuditOptions? options = null)
      {
         ArgumentNullException.ThrowIfNull(services);

         services.Replace(ServiceDescriptor.Singleton(sp =>
            new BeskarTokensAuditSink(sp.GetRequiredService<IAuditRecorder>(), options)));
         services.Replace(ServiceDescriptor.Singleton<ITokenAuditSink>(static sp =>
            sp.GetRequiredService<BeskarTokensAuditSink>()));
         services.Replace(ServiceDescriptor.Singleton<IPermissionAuditObserver>(static sp =>
            sp.GetRequiredService<BeskarTokensAuditSink>()));

         return services;
      }
   }
}
