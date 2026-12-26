using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Tokens.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Tokens.Secrets.DependencyInjection;

/// <summary>
/// Dependency injection extensions wiring <c>Beskar.Secrets</c> key rings into <c>Beskar.Tokens</c>.
/// </summary>
public static class SecretsTokenServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>Replaces <see cref="ISymmetricTokenKeyProvider"/> with a <see cref="SecretsSymmetricTokenKeyProvider"/> backed by <see cref="IKeyRing"/>.</summary>
      public IServiceCollection UseBeskarSecretsSymmetricKeys(
         string keyName,
         KeyPurpose purpose = KeyPurpose.SymmetricSigning)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

         services.Replace(ServiceDescriptor.Singleton<ISymmetricTokenKeyProvider>(sp =>
            new SecretsSymmetricTokenKeyProvider(
               sp.GetRequiredService<IKeyRing>(),
               keyName,
               purpose,
               sp.GetService<TimeProvider>())));

         return services;
      }

      /// <summary>Replaces <see cref="IAsymmetricTokenKeyProvider"/> with a <see cref="SecretsAsymmetricTokenKeyProvider"/> backed by <see cref="AsymmetricSigningKeyRing"/>.</summary>
      public IServiceCollection UseBeskarSecretsAsymmetricKeys(string keyName)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

         services.Replace(ServiceDescriptor.Singleton<IAsymmetricTokenKeyProvider>(sp =>
            new SecretsAsymmetricTokenKeyProvider(
               sp.GetRequiredService<AsymmetricSigningKeyRing>(),
               keyName,
               sp.GetService<TimeProvider>())));

         return services;
      }

      /// <summary>Registers or replaces <see cref="IPasswordPepperProvider"/> with a <see cref="SecretsPasswordPepperProvider"/> backed by <see cref="IKeyRing"/>.</summary>
      public IServiceCollection UseBeskarSecretsPasswordPepper(
         string keyName,
         KeyPurpose purpose = KeyPurpose.SymmetricSigning)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

         services.Replace(ServiceDescriptor.Singleton<IPasswordPepperProvider>(sp =>
            new SecretsPasswordPepperProvider(
               sp.GetRequiredService<IKeyRing>(),
               keyName,
               purpose,
               sp.GetService<TimeProvider>())));

         return services;
      }
   }
}
