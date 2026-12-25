using System.Globalization;
using System.Text;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Secrets.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.Secrets.Example;

/// <summary>
/// Standalone example demonstrating <c>Beskar.Tokens.Secrets</c> wiring <c>Beskar.Secrets</c> key rings
/// into <c>Beskar.Tokens</c> for zero-downtime symmetric/asymmetric rotation, API key pepper rehash,
/// Argon2id password pepper rotation, JWKS export, and version revocation.
/// </summary>
public static class Program
{
   /// <summary>Runs the <c>Beskar.Tokens.Secrets</c> adapter example.</summary>
   public static async Task Main()
   {
      Console.WriteLine("=== Beskar.Tokens.Secrets Adapter Example ===");
      Console.WriteLine();

      using var symmetricRing = new InMemoryKeyRing();
      symmetricRing.CreateKey("tokens-sym", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);
      symmetricRing.CreateKey("tokens-pepper", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      using var asymmetricRing = new AsymmetricSigningKeyRing();
      asymmetricRing.CreateKey("tokens-ec", SigningAlgorithm.EcdsaP384Sha384);

      var services = new ServiceCollection();
      services.AddSingleton<IKeyRing>(symmetricRing);
      services.AddSingleton(asymmetricRing);
      services.AddBeskarTokens(
         apiKeyOptions: new ApiKeyOptions { AutoRehashOnPepperRotation = true },
         passwordHasherOptions: PasswordHasherOptions.OwaspInteractive);
      services.UseBeskarSecretsSymmetricKeys("tokens-sym", KeyPurpose.SymmetricSigning);
      services.UseBeskarSecretsAsymmetricKeys("tokens-ec");
      services.UseBeskarSecretsPasswordPepper("tokens-pepper", KeyPurpose.SymmetricSigning);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var jwt = provider.GetRequiredService<IJwtTokenService>();
      var paseto = provider.GetRequiredService<IPasetoTokenService>();
      var apiKeys = provider.GetRequiredService<IApiKeyService>();
      var actions = provider.GetRequiredService<IActionTokenService>();
      var passwords = provider.GetRequiredService<IPasswordHasher>();

      var apiKeyV1 = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-payments",
         TenantId = "tenant-north",
         Name = "Payments Worker",
         Scopes = ["payments:write"]
      })).Success;

      const string userPassword = "North-Vault-Passphrase!2026";
      var passwordHashV1 = passwords.HashPassword(userPassword.AsSpan()).Success;

      var jwtV1 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES384,
         Subject = "user-101",
         Issuer = "https://auth.example.com",
         Audiences = ["payments-api"],
         TenantId = "tenant-north",
         Lifetime = TimeSpan.FromMinutes(15)
      }).Success!;

      var assertion = Encoding.UTF8.GetBytes("tenant-north|payments");
      var pasetoV1 = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user-101",
         Issuer = "https://auth.example.com",
         Audience = "payments-api",
         TenantId = "tenant-north",
         ImplicitAssertion = assertion
      }).Success!;

      var actionV1 = actions.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "user-101",
         Target = "user-101@example.com",
         EncryptPayload = true,
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      Console.WriteLine($"1. Issued credentials under v1 keys: API key pepper='{apiKeyV1.Record.PepperKeyId}', action key='{actionV1.Payload.KeyId}'.");

      symmetricRing.RotateKey("tokens-sym");
      symmetricRing.RotateKey("tokens-pepper");
      asymmetricRing.RotateKey("tokens-ec");

      var jwtV2 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES384,
         Subject = "user-101",
         Issuer = "https://auth.example.com",
         Audiences = ["payments-api"],
         TenantId = "tenant-north",
         Lifetime = TimeSpan.FromMinutes(15)
      }).Success!;

      var pasetoV3PubV2 = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "user-101",
         Issuer = "https://auth.example.com",
         Audience = "payments-api",
         ImplicitAssertion = assertion
      }).Success!;

      var jwtOpts = new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.ES384],
         ExpectedIssuer = "https://auth.example.com",
         ExpectedAudience = "payments-api"
      };

      var jwtV1Check = jwt.Validate(jwtV1.AsSpan(), jwtOpts);
      var jwtV2Check = jwt.Validate(jwtV2.AsSpan(), jwtOpts);
      var pasetoV1Check = paseto.Validate(pasetoV1.AsSpan(), new PasetoValidationOptions { ImplicitAssertion = assertion });
      var pasetoV3Check = paseto.Validate(pasetoV3PubV2.AsSpan(), new PasetoValidationOptions { ImplicitAssertion = assertion });

      var rehashedApiKey = await apiKeys.ValidateAsync(apiKeyV1.PlaintextKey.AsMemory());
      var pwdV1Check = passwords.VerifyPassword(userPassword.AsSpan(), passwordHashV1.AsSpan());
      var passwordHashV2 = passwords.HashPassword(userPassword.AsSpan()).Success;
      var actionCheck = actions.Validate(actionV1.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification,
         ExpectedTarget = "user-101@example.com",
         Consume = true
      });

      Console.WriteLine($"2. Zero-downtime rotation -> JWT v1='{jwtV1Check.Success!.VerifiedKeyId}', JWT v2='{jwtV2Check.Success!.VerifiedKeyId}', PASETO v4.local='{pasetoV1Check.Success!.VerifiedKeyId}', PASETO v3.public='{pasetoV3Check.Success!.VerifiedKeyId}'.");
      Console.WriteLine($"   API key auto-rehashed on v2 pepper -> '{rehashedApiKey.Success!.Record.PepperKeyId}' | Password v1 valid={pwdV1Check.IsValid}, needsRehash={pwdV1Check.NeedsRehash} (pepper='{pwdV1Check.PepperKeyId}') | Action token v1 consumed={!actionCheck.Failed}");
      Console.WriteLine($"   JWKS exported with both active & retired public keys ({jwt.ExportJwksJson().Length.ToString(CultureInfo.InvariantCulture)} chars).");

      asymmetricRing.RevokeKey("tokens-ec", version: 1);
      symmetricRing.RevokeKey("tokens-sym", version: 1);
      symmetricRing.RevokeKey("tokens-pepper", version: 1);

      var jwtV1AfterRevoke = jwt.Validate(jwtV1.AsSpan(), jwtOpts);
      var jwtV2AfterRevoke = jwt.Validate(jwtV2.AsSpan(), jwtOpts);
      var pasetoV1AfterRevoke = paseto.Validate(pasetoV1.AsSpan(), new PasetoValidationOptions { ImplicitAssertion = assertion });
      var apiKeyAfterV1Revoke = await apiKeys.ValidateAsync(apiKeyV1.PlaintextKey.AsMemory());
      var pwdV1AfterRevoke = passwords.VerifyPassword(userPassword.AsSpan(), passwordHashV1.AsSpan());
      var pwdV2AfterRevoke = passwords.VerifyPassword(userPassword.AsSpan(), passwordHashV2.AsSpan());

      Console.WriteLine($"3. After revoking v1 keys -> JWT v1={jwtV1AfterRevoke.Error.Code.ToFastString()}, PASETO v1={pasetoV1AfterRevoke.Error.Code.ToFastString()}, Password v1={pwdV1AfterRevoke.Error?.Code.ToFastString()} | JWT v2 valid={!jwtV2AfterRevoke.Failed}, Password v2 valid={pwdV2AfterRevoke.IsValid}, rehashed API key valid={!apiKeyAfterV1Revoke.Failed}.");
      Console.WriteLine();
      Console.WriteLine("Beskar.Tokens.Secrets example completed cleanly.");
   }
}
