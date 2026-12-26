using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Stores;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Tokens.DependencyInjection;

/// <summary>
/// NativeAOT-safe dependency injection registrations for <c>Beskar.Tokens</c>.
/// Clones symmetric key templates per service provider build so disposing one provider never zeroes another provider's keys.
/// </summary>
public static class TokenServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>Registers all core <c>Beskar.Tokens</c> services with in-memory defaults and reusable cloned key material.</summary>
      public IServiceCollection AddBeskarTokens(
         InMemorySymmetricTokenKeyProvider? symmetricKeyTemplate = null,
         ApiKeyOptions? apiKeyOptions = null,
         TotpOptions? totpOptions = null,
         ActionTokenOptions? actionTokenOptions = null,
         PasswordHasherOptions? passwordHasherOptions = null,
         InMemoryPasswordPepperProvider? passwordPepperTemplate = null,
         TimeSpan? revocationClockSkewGrace = null)
      {
         ArgumentNullException.ThrowIfNull(services);

         if (revocationClockSkewGrace.HasValue && revocationClockSkewGrace.Value < TimeSpan.Zero)
         {
            throw new ArgumentOutOfRangeException(nameof(revocationClockSkewGrace), "Clock skew grace cannot be negative.");
         }

         var symmetricSnapshot = symmetricKeyTemplate?.Clone();
         var pepperSnapshot = passwordPepperTemplate?.Clone();

         services.TryAddSingleton(TimeProvider.System);
         services.TryAddSingleton<IEd25519Provider>(Ed25519Provider.Instance);
         services.TryAddSingleton<ITokenRevocationProvider>(sp =>
            new InMemoryTokenRevocationProvider(
               sp.GetService<TimeProvider>(),
               clockSkewGrace: revocationClockSkewGrace));
         services.TryAddSingleton<IApiKeyStore>(static _ => new InMemoryApiKeyStore());
         services.TryAddSingleton<IMfaReplayStore>(static sp =>
            new InMemoryMfaReplayStore(sp.GetService<TimeProvider>()));
         services.TryAddSingleton<IOneTimeTokenConsumptionStore>(static sp =>
            new InMemoryOneTimeTokenConsumptionStore(sp.GetService<TimeProvider>()));

         if (symmetricSnapshot is not null)
         {
            services.TryAddSingleton<ISymmetricTokenKeyProvider>(sp => symmetricSnapshot.Clone(sp.GetService<TimeProvider>()));
         }
         else
         {
            services.TryAddSingleton<ISymmetricTokenKeyProvider>(static sp =>
               InMemorySymmetricTokenKeyProvider.CreateRandom(32, "sym", sp.GetService<TimeProvider>()));
         }

         services.TryAddSingleton<IAsymmetricTokenKeyProvider>(static sp =>
            new InMemoryAsymmetricTokenKeyProvider(
               sp.GetService<TimeProvider>(),
               sp.GetService<IEd25519Provider>()));

         services.TryAddSingleton<IApiKeyService>(sp =>
            new ApiKeyService(
               sp.GetRequiredService<IApiKeyStore>(),
               sp.GetRequiredService<ISymmetricTokenKeyProvider>(),
               sp.GetService<ITokenRevocationProvider>(),
               sp.GetService<ITokenAuditSink>(),
               sp.GetService<TimeProvider>(),
               apiKeyOptions));

         services.TryAddSingleton<IJwtTokenService>(sp =>
            new JwtTokenService(
               sp.GetService<ISymmetricTokenKeyProvider>(),
               sp.GetService<IAsymmetricTokenKeyProvider>(),
               sp.GetService<ITokenRevocationProvider>(),
               sp.GetService<ITokenAuditSink>(),
               sp.GetService<TimeProvider>()));

         services.TryAddSingleton<IPasetoTokenService>(sp =>
            new PasetoTokenService(
               sp.GetService<ISymmetricTokenKeyProvider>(),
               sp.GetService<IAsymmetricTokenKeyProvider>(),
               sp.GetService<ITokenRevocationProvider>(),
               sp.GetService<ITokenAuditSink>(),
               sp.GetService<TimeProvider>()));

         services.TryAddSingleton<ITotpService>(sp =>
            new TotpService(
               sp.GetService<IMfaReplayStore>(),
               sp.GetService<ISymmetricTokenKeyProvider>(),
               sp.GetService<ITokenAuditSink>(),
               sp.GetService<TimeProvider>(),
               totpOptions));

         services.TryAddSingleton<IActionTokenService>(sp =>
            new ActionTokenService(
               sp.GetRequiredService<ISymmetricTokenKeyProvider>(),
               sp.GetRequiredService<IOneTimeTokenConsumptionStore>(),
               sp.GetService<ITokenRevocationProvider>(),
               sp.GetService<ITokenAuditSink>(),
               sp.GetService<TimeProvider>(),
               actionTokenOptions));

         if (pepperSnapshot is not null)
         {
            services.TryAddSingleton<IPasswordPepperProvider>(_ => pepperSnapshot.Clone());
         }

         services.TryAddSingleton<IPasswordHasher>(sp =>
            new Argon2idPasswordHasher(
               sp.GetService<IPasswordPepperProvider>(),
               passwordHasherOptions,
               sp.GetService<ITokenAuditSink>(),
               sp.GetService<TimeProvider>()));

         return services;
      }
   }
}
