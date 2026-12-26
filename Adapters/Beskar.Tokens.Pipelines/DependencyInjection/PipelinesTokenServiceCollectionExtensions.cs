using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Tokens.Pipelines.DependencyInjection;

/// <summary>
/// Dependency injection extensions connecting <c>Beskar.Tokens</c> and <c>Beskar.Pipelines</c> / <c>Beskar.Pipelines.Mqtt</c>.
/// </summary>
public static class PipelinesTokenServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>
      /// Bridges <see cref="ITokenRevocationProvider"/> onto the registered <see cref="ITokenRevocationStore"/>
      /// (such as <c>MqttTokenRevocationSync</c>) and registers <see cref="CompositePipelineTokenAuthenticator"/> as <see cref="ITokenAuthenticator"/>.
      /// </summary>
      public IServiceCollection AddBeskarTokensPipelinesBridge(
         CompositePipelineTokenOptions? options = null,
         TimeSpan? revocationClockSkewGrace = null)
      {
         ArgumentNullException.ThrowIfNull(services);

         if (revocationClockSkewGrace.HasValue && revocationClockSkewGrace.Value < TimeSpan.Zero)
         {
            throw new ArgumentOutOfRangeException(nameof(revocationClockSkewGrace), "Clock skew grace cannot be negative.");
         }

         services.TryAddSingleton(sp =>
            new PipelinesRevocationBridge(sp.GetRequiredService<ITokenRevocationStore>(), revocationClockSkewGrace));
         services.Replace(ServiceDescriptor.Singleton<ITokenRevocationProvider>(static sp =>
            sp.GetRequiredService<PipelinesRevocationBridge>()));

         services.Replace(ServiceDescriptor.Singleton<ITokenAuthenticator>(sp =>
            new CompositePipelineTokenAuthenticator(
               sp.GetService<IJwtTokenService>(),
               sp.GetService<IPasetoTokenService>(),
               sp.GetService<IApiKeyService>(),
               sp.GetService<TimeProvider>(),
               options)));

         return services;
      }
   }
}
