using System.Globalization;
using System.Security.Cryptography;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.DependencyInjection;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Pipelines;
using Beskar.Tokens.Pipelines.DependencyInjection;
using Beskar.Tokens.Secrets;
using Beskar.Tokens.Secrets.DependencyInjection;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class PipelinesAndSecretsAdaptersComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments("jwt-key:v1", true, "jwt-key", 1u)]
   [Arguments("jwt-key:v42", true, "jwt-key", 42u)]
   [Arguments("my_key:v999999", true, "my_key", 999999u)]
   [Arguments("jwt-key:v0", false, "", 0u)]
   [Arguments("jwt-key:v01", false, "", 0u)]
   [Arguments("jwt-key:v", false, "", 0u)]
   [Arguments(":v1", false, "", 0u)]
   [Arguments("jwt-key", false, "", 0u)]
   [Arguments("jwt-key:v-1", false, "", 0u)]
   [Arguments("jwt-key:vabc", false, "", 0u)]
   [Arguments("jwt-key:v9999999999999", false, "", 0u)]
   public async Task SecretsSymmetricProviderTryParseKeyIdMatrixWorks(
      string rawKeyId,
      bool expectedOk,
      string expectedName,
      uint expectedVersion)
   {
      var ok = SecretsSymmetricTokenKeyProvider.TryParseKeyId(rawKeyId.AsSpan(), out var parsedName, out var version);
      var nameStr = ok ? parsedName.ToString() : string.Empty;

      await Assert.That(ok).IsEqualTo(expectedOk);
      await Assert.That(nameStr).IsEqualTo(expectedName);
      await Assert.That(version).IsEqualTo(expectedVersion);
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   [Arguments("bad:name")]
   [Arguments("bad.name")]
   [Arguments("bad name")]
   [Arguments("bad\nname")]
   public async Task SecretsSymmetricAndAsymmetricProvidersRejectInvalidKeyNames(string badName)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var symRing = new InMemoryKeyRing(clock);
      using var asymRing = new AsymmetricSigningKeyRing(clock);

      var symThrew = false;

      try
      {
         _ = new SecretsSymmetricTokenKeyProvider(symRing, badName, timeProvider: clock);
      }
      catch (ArgumentException)
      {
         symThrew = true;
      }

      var asymThrew = false;

      try
      {
         _ = new SecretsAsymmetricTokenKeyProvider(asymRing, badName);
      }
      catch (ArgumentException)
      {
         asymThrew = true;
      }

      await Assert.That(symThrew).IsTrue();
      await Assert.That(asymThrew).IsTrue();
   }

   [Test]
   [Arguments("")]
   [Arguments("   ")]
   [Arguments("bad:pepper")]
   [Arguments("bad/pepper")]
   [Arguments("bad pepper")]
   public async Task SecretsPasswordPepperProviderRejectsInvalidKeyNames(string badName)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var ring = new InMemoryKeyRing(clock);
      var threw = false;

      try
      {
         _ = new SecretsPasswordPepperProvider(ring, badName);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(SigningAlgorithm.EcdsaP256Sha256, JwtAlgorithm.ES256)]
   [Arguments(SigningAlgorithm.EcdsaP384Sha384, JwtAlgorithm.ES384)]
   public async Task SecretsAsymmetricProviderSignsVerifiesRotatesAndExportsPublicKeys(
      SigningAlgorithm secretsAlg,
      JwtAlgorithm jwtAlg)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var ring = new AsymmetricSigningKeyRing(clock);
      ring.CreateKey("signing", secretsAlg);

      var provider = new SecretsAsymmetricTokenKeyProvider(ring, "signing");
      var jwt = new JwtTokenService(asymmetricKeyProvider: provider, timeProvider: clock);

      var t1 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = jwtAlg,
         Subject = "user:sec",
         Lifetime = TimeSpan.FromMinutes(10)
      });

      await Assert.That(t1.Failed).IsFalse();

      ring.RotateKey("signing");

      var t2 = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = jwtAlg,
         Subject = "user:sec",
         Lifetime = TimeSpan.FromMinutes(10)
      });

      await Assert.That(t2.Failed).IsFalse();

      var opts = new JwtValidationOptions { AllowedAlgorithms = [jwtAlg], ClockSkew = TimeSpan.Zero };
      var v1 = jwt.Validate(t1.Success!.AsSpan(), opts);
      var v2 = jwt.Validate(t2.Success!.AsSpan(), opts);

      await Assert.That(v1.Failed).IsFalse();
      await Assert.That(v2.Failed).IsFalse();
      await Assert.That(v1.Success!.Header.KeyId).IsEqualTo("signing:v1");
      await Assert.That(v2.Success!.Header.KeyId).IsEqualTo("signing:v2");
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(2);

      ring.RevokeKey("signing", 1);
      var v1Revoked = jwt.Validate(t1.Success.AsSpan(), opts);
      await Assert.That(v1Revoked.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(1);
   }

   [Test]
   public async Task SecretsDiExtensionsWireSymmetricAsymmetricAndPepperProvidersEndToEnd()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var symRing = new InMemoryKeyRing(clock);
      symRing.CreateKey("tok-sym", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);
      symRing.CreateKey("pw-pep", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("tok-asym", SigningAlgorithm.EcdsaP384Sha384);

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddSingleton<IKeyRing>(symRing);
      services.AddSingleton(asymRing);
      services.AddBeskarTokens(passwordHasherOptions: PasswordHasherOptions.Testing);
      services.UseBeskarSecretsSymmetricKeys("tok-sym");
      services.UseBeskarSecretsAsymmetricKeys("tok-asym");
      services.UseBeskarSecretsPasswordPepper("pw-pep");

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var jwt = provider.GetRequiredService<IJwtTokenService>();
      var paseto = provider.GetRequiredService<IPasetoTokenService>();
      var hasher = provider.GetRequiredService<IPasswordHasher>();

      var hsJwt = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.HS256, Subject = "u1" }).Success!;
      var ecJwt = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.ES384, Subject = "u1" }).Success!;
      var v4Local = paseto.Issue(new PasetoIssueRequest { Version = PasetoVersion.V4, Purpose = PasetoPurpose.Local, Subject = "u1" }).Success!;
      var v3Pub = paseto.Issue(new PasetoIssueRequest { Version = PasetoVersion.V3, Purpose = PasetoPurpose.Public, Subject = "u1" }).Success!;
      var pwHash = hasher.HashPassword("S3cur3-P@ss!".AsSpan()).Success!;

      await Assert.That(jwt.Validate(hsJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }).Failed).IsFalse();
      await Assert.That(jwt.Validate(ecJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES384] }).Failed).IsFalse();
      await Assert.That(paseto.Validate(v4Local.AsSpan()).Failed).IsFalse();
      await Assert.That(paseto.Validate(v3Pub.AsSpan()).Failed).IsFalse();
      await Assert.That(hasher.VerifyPassword("S3cur3-P@ss!".AsSpan(), pwHash.AsSpan()).IsValid).IsTrue();

      var unsupportedRes = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.EdDSA, Subject = "u1" });
      await Assert.That(unsupportedRes.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      var asymProvider = provider.GetRequiredService<IAsymmetricTokenKeyProvider>();
      var sigBuf = new byte[128];
      var directUnsupported = asymProvider.TrySignJwt(JwtAlgorithm.EdDSA, "payload"u8, sigBuf, out _);
      await Assert.That(directUnsupported.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      var symProvider = provider.GetRequiredService<ISymmetricTokenKeyProvider>();
      var wrongNameBuf = new byte[32];
      await Assert.That(symProvider.TryExportKey("other-key:v1".AsSpan(), wrongNameBuf, out _).Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);
      await Assert.That(symProvider.TryExportKey("tok-sym:v1".AsSpan(), new byte[16], out _).Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
   }

   [Test]
   [Arguments(JwtAlgorithm.RS256)]
   [Arguments(JwtAlgorithm.RS384)]
   [Arguments(JwtAlgorithm.RS512)]
   [Arguments(JwtAlgorithm.PS256)]
   [Arguments(JwtAlgorithm.PS384)]
   [Arguments(JwtAlgorithm.PS512)]
   [Arguments(JwtAlgorithm.ES512)]
   [Arguments(JwtAlgorithm.EdDSA)]
   [Arguments(JwtAlgorithm.MLDsa44)]
   [Arguments(JwtAlgorithm.MLDsa65)]
   [Arguments(JwtAlgorithm.MLDsa87)]
   public async Task SecretsAsymmetricProviderRejectsUnsupportedJwtAlgorithms(JwtAlgorithm unsupportedAlgorithm)
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var ring = new AsymmetricSigningKeyRing(clock);
      ring.CreateKey("ec", SigningAlgorithm.EcdsaP256Sha256);
      var provider = new SecretsAsymmetricTokenKeyProvider(ring, "ec");

      var sigBuf = new byte[128];
      var signRes = provider.TrySignJwt(unsupportedAlgorithm, "hello"u8, sigBuf, out _);
      var verifyRes = provider.TryVerifyJwt(unsupportedAlgorithm, "ec:v1".AsSpan(), "hello"u8, sigBuf.AsSpan(0, 64));

      await Assert.That(signRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);
      await Assert.That(verifyRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);
   }

   [Test]
   [Arguments(TokenFormat.PasetoV4Local)]
   [Arguments(TokenFormat.Jwt)]
   public async Task CompositePipelineAuthenticatorIssuesValidatesAndRevokesTokensAcrossFormats(TokenFormat issueFormat)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var revStore = new SignalingRevocationStore(clock);

      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);
      services.AddSingleton<ITokenRevocationStore>(revStore);
      services.AddBeskarTokens();
      services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();
      services.AddBeskarTokensPipelinesBridge(new CompositePipelineTokenOptions
      {
         DefaultIssueFormat = issueFormat,
         DefaultJwtAlgorithm = JwtAlgorithm.HS256,
         Issuer = "https://pipe.test",
         Audience = "pipe-api",
         JwtValidation = new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.HS256],
            ExpectedIssuer = "https://pipe.test",
            ExpectedAudience = "pipe-api",
            ClockSkew = TimeSpan.Zero
         },
         PasetoValidation = new PasetoValidationOptions
         {
            ExpectedIssuer = "https://pipe.test",
            ExpectedAudience = "pipe-api",
            ClockSkew = TimeSpan.Zero
         }
      });

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var auth = provider.GetRequiredService<ITokenAuthenticator>();
      var revBridge = provider.GetRequiredService<PipelinesRevocationBridge>();
      var evaluator = provider.GetRequiredService<IScopedPermissionEvaluator<TestApiPermissionMask>>();

      var sourcePrincipal = new PipelinePrincipal(
         "user:pipe",
         "Pipe User",
         "acme",
         ["Writer"],
         ["orders:read", "orders:write"],
         BaseTime.AddMinutes(15),
         "pipe-jti-1");

      var issued = auth.IssueToken(sourcePrincipal);

      var ok = auth.TryAuthenticate(issued.AsSpan(), out var principal);
      await Assert.That(ok).IsTrue();
      await Assert.That(principal).IsNotNull();
      await Assert.That(principal!.UserId).IsEqualTo("user:pipe");
      await Assert.That(principal.TenantId).IsEqualTo("acme");

      var allowed = await evaluator.EvaluateAsync(principal, TestApiPermissionMask.OrdersWrite, targetTenantId: "acme");
      var denied = await evaluator.EvaluateAsync(principal, TestApiPermissionMask.AdminRoot, targetTenantId: "acme");
      await Assert.That(allowed.IsAllowed).IsTrue();
      await Assert.That(denied.IsAllowed).IsFalse();

      await Assert.That(revBridge.IsClusterSynced).IsFalse();
      await revBridge.RevokeAndBroadcastAsync(principal.TokenId!, BaseTime.AddMinutes(30));
      await revBridge.FlushAsync();

      await Assert.That(revBridge.IsRevoked(principal.TokenId!.AsSpan())).IsTrue();
      await Assert.That(auth.TryAuthenticate(issued.AsSpan(), out _)).IsFalse();
   }

   [Test]
   public async Task CompositePipelineAuthenticatorRejectsEmptyAndNullTokensAndValidatesApiKeys()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pipe", clock);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym, timeProvider: clock);
      var auth = new CompositePipelineTokenAuthenticator(apiKeyService: apiKeys, timeProvider: clock);

      await Assert.That(auth.TryAuthenticate(ReadOnlySpan<char>.Empty, out _)).IsFalse();
      await Assert.That(auth.TryAuthenticate("   ".AsSpan(), out _)).IsFalse();
      await Assert.That(auth.TryAuthenticate("garbage-token".AsSpan(), out _)).IsFalse();

      var key = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:worker",
         TenantId = "acme",
         Scopes = ["items:read"]
      })).Success!;

      var ok = auth.TryAuthenticate(key.PlaintextKey.AsSpan(), out var principal);
      await Assert.That(ok).IsTrue();
      await Assert.That(principal).IsNotNull();
      await Assert.That(principal!.UserId).IsEqualTo("svc:worker");
      await Assert.That(principal.TenantId).IsEqualTo("acme");
   }

   [Test]
   public async Task CompositePipelineAuthenticatorAuditsFailedApiKeysRejectsControlCharsAndEnforcesApiKeyCeilingOnClones()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pipe-sec", clock);
      var auditSink = new CapturingTokenAuditSink();
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym, auditSink: auditSink, timeProvider: clock);
      var auth = new CompositePipelineTokenAuthenticator(
         jwtService: jwt,
         apiKeyService: apiKeys,
         timeProvider: clock,
         options: new CompositePipelineTokenOptions { DefaultIssueFormat = TokenFormat.Jwt });

      var forgedKey = "bsk_live_deadbeef0123456789abcdef0123456789abcdef";
      await Assert.That(auth.TryAuthenticate(forgedKey.AsSpan(), out _)).IsFalse();

      var events = auditSink.Snapshot();
      await Assert.That(events.Any(static e => e.Action == TokenAuditAction.ApiKeyValidationFailed && !e.Succeeded)).IsTrue();

      var validKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc:narrow",
         TenantId = "acme",
         Scopes = ["orders:read"]
      })).Success!;

      await Assert.That(auth.TryAuthenticate($"\r\n{validKey.PlaintextKey}\n".AsSpan(), out _)).IsFalse();

      var ok = auth.TryAuthenticate(validKey.PlaintextKey.AsSpan(), out var apiPrincipal);
      await Assert.That(ok).IsTrue();

      var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(TestApiPermissionCatalog.Instance);
      var ctx = PipelinePermissionBridge.ToPermissionContext(
         apiPrincipal!,
         TestApiPermissionCatalog.Instance,
         roleStore,
         directGrants: TestApiPermissionMask.AdminRoot,
         attenuateByTokenScopes: false);

      var engine = new PermissionPolicyEngine<TestApiPermissionMask>(TestApiPermissionCatalog.Instance, clock);
      var adminReq = ctx.CreateRequest(TestApiPermissionMask.AdminRoot);
      await Assert.That(engine.Evaluate(in adminReq).IsAllowed).IsFalse();

      var clonedPrincipal = new PipelinePrincipal(
         apiPrincipal!.UserId,
         "cloned-display",
         apiPrincipal.TenantId,
         apiPrincipal.Roles.ToArray(),
         apiPrincipal.Scopes.ToArray(),
         apiPrincipal.ExpiresAtUtc,
         apiPrincipal.TokenId);

      var threwOnCloneIssue = false;

      try
      {
         _ = auth.IssueToken(clonedPrincipal);
      }
      catch (ArgumentException)
      {
         threwOnCloneIssue = true;
      }

      await Assert.That(threwOnCloneIssue).IsTrue();

      var nonExpiringUser = new PipelinePrincipal(
         "user:forever",
         "Forever User",
         "acme",
         ["Viewer"],
         ["orders:read"],
         DateTimeOffset.MaxValue,
         "tok-forever");

      var minted = auth.IssueToken(nonExpiringUser);
      await Assert.That(string.IsNullOrEmpty(minted)).IsFalse();
      await Assert.That(auth.TryAuthenticate(minted.AsSpan(), out var verifiedForever)).IsTrue();
      await Assert.That(verifiedForever!.UserId).IsEqualTo("user:forever");
   }

   [Test]
   public async Task SecretsAsymmetricAndPepperProvidersRejectExpiredActiveKeysOnSignAndExport()
   {
      var clock = new DeterministicTestClock(BaseTime);
      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("tok-ec", SigningAlgorithm.EcdsaP384Sha384, lifetime: TimeSpan.FromMinutes(5));
      var asymProvider = new SecretsAsymmetricTokenKeyProvider(asymRing, "tok-ec", clock);

      using var symRing = new InMemoryKeyRing(clock);
      symRing.CreateKey("pep-key", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning, lifetime: TimeSpan.FromMinutes(5));
      var pepperProvider = new SecretsPasswordPepperProvider(symRing, "pep-key", KeyPurpose.SymmetricSigning, clock);

      var sigBuf = new byte[96];
      var activeSignJwt = asymProvider.TrySignJwt(JwtAlgorithm.ES384, "data"u8, sigBuf, out _);
      var activeSignP3 = asymProvider.TrySignPasetoV3Public("msg"u8, default, default, sigBuf, out _);
      var activePepper = pepperProvider.TryExportActivePepper(new byte[32], out var activePepKid, out _);

      await Assert.That(activeSignJwt.Failed).IsFalse();
      await Assert.That(activeSignP3.Failed).IsFalse();
      await Assert.That(activePepper.Failed).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(6));

      var expiredSignJwt = asymProvider.TrySignJwt(JwtAlgorithm.ES384, "data"u8, sigBuf, out _);
      var expiredSignP3 = asymProvider.TrySignPasetoV3Public("msg"u8, default, default, sigBuf, out _);
      var expiredActivePepper = pepperProvider.TryExportActivePepper(new byte[32], out _, out _);
      var historicalPepper = pepperProvider.TryExportPepper(activePepKid.AsSpan(), new byte[32], out var histLen);

      await Assert.That(expiredSignJwt.Failed).IsTrue();
      await Assert.That(expiredSignJwt.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
      await Assert.That(expiredSignP3.Failed).IsTrue();
      await Assert.That(expiredSignP3.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
      await Assert.That(expiredActivePepper.Failed).IsTrue();
      await Assert.That(expiredActivePepper.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);
      await Assert.That(historicalPepper.Failed).IsFalse();
      await Assert.That(histLen).IsEqualTo(32);
   }
}
