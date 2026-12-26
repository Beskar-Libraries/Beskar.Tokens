using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Pipelines;
using Beskar.Tokens.Secrets;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class RedTeamSecurityAuditTests
{
   [Test]
   public async Task PrmScopeInjectionCannotEscalatePrivilegesThroughPipelineAuthenticatorOrBridge()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var symKeys = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "sym", clock);
      var apiStore = new InMemoryApiKeyStore();
      var jwtService = new JwtTokenService(symmetricKeyProvider: symKeys, timeProvider: clock);
      var pasetoService = new PasetoTokenService(symmetricKeyProvider: symKeys, timeProvider: clock);
      var apiKeyService = new ApiKeyService(apiStore, symKeys, timeProvider: clock);

      var authenticator = new CompositePipelineTokenAuthenticator(
         jwtService,
         pasetoService,
         apiKeyService,
         clock,
         new CompositePipelineTokenOptions
         {
            JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }
         });

      var adminCompact = TestApiPermissionMask.All.ToCompactString();
      var injectedScope = CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix + adminCompact;

      var jwtRes = jwtService.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "attacker",
         Lifetime = TimeSpan.FromMinutes(10),
         Scopes = ["orders:read", injectedScope]
      });
      await Assert.That(jwtRes.Failed).IsFalse();

      var pasetoRes = pasetoService.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "attacker",
         Lifetime = TimeSpan.FromMinutes(10),
         Scopes = ["orders:read", injectedScope]
      });
      await Assert.That(pasetoRes.Failed).IsFalse();

      var apiKeyRes = await apiKeyService.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "attacker",
         Scopes = ["orders:read", injectedScope]
      });
      await Assert.That(apiKeyRes.Failed).IsFalse();

      var engine = new PermissionPolicyEngine<TestApiPermissionMask>(TestApiPermissionCatalog.Instance, clock);
      var roleStore = new InMemoryRolePermissionStore<TestApiPermissionMask>(TestApiPermissionCatalog.Instance);

      foreach (var rawToken in new[] { jwtRes.Success, pasetoRes.Success, apiKeyRes.Success.PlaintextKey })
      {
         var ok = authenticator.TryAuthenticate(rawToken.AsSpan(), out var principal);
         await Assert.That(ok).IsTrue();
         await Assert.That(principal!.Scopes.Span.ToArray().Any(static s => s.StartsWith("prm:", StringComparison.OrdinalIgnoreCase))).IsFalse();

         var adminCheck = engine.Evaluate(principal, roleStore, TestApiPermissionMask.AdminRoot, treatTokenScopesAsGrants: true);
         await Assert.That(adminCheck.IsAllowed).IsFalse();

         var readCheck = engine.Evaluate(principal, roleStore, TestApiPermissionMask.OrdersRead, treatTokenScopesAsGrants: true);
         await Assert.That(readCheck.IsAllowed).IsTrue();
      }

      var dualMaskPrincipal = new PipelinePrincipal(
         "attacker",
         "Attacker",
         tenantId: null,
         roles: [],
         scopes:
         [
            CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix + TestApiPermissionMask.OrdersRead.ToCompactString(),
            CompositePipelineTokenAuthenticator.PermissionMaskScopePrefix + adminCompact
         ],
         expiresAtUtc: clock.GetUtcNow().AddMinutes(10));

      var dualCheck = engine.Evaluate(dualMaskPrincipal, roleStore, TestApiPermissionMask.OrdersRead);
      await Assert.That(dualCheck.IsAllowed).IsFalse();
      await Assert.That(dualCheck.EffectiveMask.IsEmpty).IsTrue();
   }

   [Test]
   public async Task ImportJwksJsonProtectsPrivateAndRevokedKeysIsAtomicAndEnforcesKeyOpsAndRsaBounds()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var issuerKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      issuerKeys.GenerateKey("shared-kid", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      issuerKeys.GenerateKey("revoked-kid", AsymmetricKeyAlgorithm.Ed25519, makeActive: false);
      issuerKeys.GenerateKey("good-kid", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);

      var issuerJwt = new JwtTokenService(asymmetricKeyProvider: issuerKeys, timeProvider: clock);
      var allJwks = issuerJwt.ExportJwksJson();

      using var targetKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      targetKeys.GenerateKey("shared-kid", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      targetKeys.GenerateKey("revoked-kid", AsymmetricKeyAlgorithm.Ed25519, makeActive: false);
      targetKeys.RevokeKey("revoked-kid");

      var overwriteAttempt = targetKeys.ImportJwksJson(allJwks.AsSpan());
      await Assert.That(overwriteAttempt.Failed).IsTrue();
      await Assert.That(targetKeys.GetPublicKeys().Any(static k => k.KeyId == "good-kid")).IsFalse();

      var targetJwt = new JwtTokenService(asymmetricKeyProvider: targetKeys, timeProvider: clock);
      var signStillWorks = targetJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         KeyId = "shared-kid",
         Subject = "still-private",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(signStillWorks.Failed).IsFalse();

      using var issuerOnlyRevoked = new InMemoryAsymmetricTokenKeyProvider(clock);
      issuerOnlyRevoked.GenerateKey("revoked-kid", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      var revokedJwks = new JwtTokenService(asymmetricKeyProvider: issuerOnlyRevoked, timeProvider: clock).ExportJwksJson();
      var resurrectAttempt = targetKeys.ImportJwksJson(revokedJwks.AsSpan());
      await Assert.That(resurrectAttempt.Failed).IsTrue();
      await Assert.That(resurrectAttempt.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);

      using var singleGood = new InMemoryAsymmetricTokenKeyProvider(clock);
      singleGood.GenerateKey("good-ec", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      var goodJwks = new JwtTokenService(asymmetricKeyProvider: singleGood, timeProvider: clock).ExportJwksJson();
      var goodObjStart = goodJwks.IndexOf('{', goodJwks.IndexOf('['));
      var goodObjEnd = goodJwks.LastIndexOf(']', goodJwks.Length - 1);
      var goodEntry = goodJwks[goodObjStart..goodObjEnd];

      var atomicBadSecondJwks = $"{{\"keys\":[{goodEntry},{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"bad-torsion\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}]}}";
      using var atomicTarget = new InMemoryAsymmetricTokenKeyProvider(clock);
      var atomicRes = atomicTarget.ImportJwksJson(atomicBadSecondJwks.AsSpan());
      await Assert.That(atomicRes.Failed).IsTrue();
      await Assert.That(atomicTarget.GetPublicKeys().Count).IsEqualTo(0);

      var dupKidJwks = $"{{\"keys\":[{goodEntry},{goodEntry}]}}";
      var dupKidRes = atomicTarget.ImportJwksJson(dupKidJwks.AsSpan());
      await Assert.That(dupKidRes.Failed).IsTrue();

      var encryptKeyOpsEntry = goodEntry.Replace("\"use\":\"sig\"", "\"key_ops\":[\"encrypt\",\"wrapKey\"]", StringComparison.Ordinal);
      var encryptOpsJwks = $"{{\"keys\":[{encryptKeyOpsEntry}]}}";
      var encryptOpsRes = atomicTarget.ImportJwksJson(encryptOpsJwks.AsSpan());
      await Assert.That(encryptOpsRes.Failed).IsFalse();
      await Assert.That(encryptOpsRes.Success).IsEqualTo(0);

      var weakModulus = new byte[256];
      weakModulus[0] = 0x80;
      weakModulus[^1] = 0x01;
      var weakModB64 = Base64Url.EncodeToString(weakModulus);
      var expOneB64 = Base64Url.EncodeToString([0x01]);
      var weakExpJwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"bad-rsa-exp\",\"n\":\"{weakModB64}\",\"e\":\"{expOneB64}\"}}]}}";
      var weakExpRes = atomicTarget.ImportJwksJson(weakExpJwks.AsSpan());
      await Assert.That(weakExpRes.Failed).IsTrue();

      var leadingZeroMod = new byte[257];
      leadingZeroMod[0] = 0x00;
      leadingZeroMod[1] = 0x80;
      leadingZeroMod[^1] = 0x01;
      var lzModB64 = Base64Url.EncodeToString(leadingZeroMod);
      var exp65537B64 = Base64Url.EncodeToString([0x01, 0x00, 0x01]);
      var lzModJwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"lz-rsa\",\"n\":\"{lzModB64}\",\"e\":\"{exp65537B64}\"}}]}}";
      var lzModRes = atomicTarget.ImportJwksJson(lzModJwks.AsSpan());
      await Assert.That(lzModRes.Failed).IsTrue();
   }

   [Test]
   public async Task SymmetricKeyProviderEnforcesExpiryOnTryExportKeyAndPreventsRevokedResurrection()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      var keyBytes = RandomNumberGenerator.GetBytes(32);

      using var provider = new InMemorySymmetricTokenKeyProvider(
         "sym-exp",
         keyBytes,
         clock,
         expiresAtUtc: clock.GetUtcNow().AddMinutes(5));

      var jwtService = new JwtTokenService(symmetricKeyProvider: provider, timeProvider: clock);
      var issuedBeforeExpiry = jwtService.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym-exp",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(30)
      });
      await Assert.That(issuedBeforeExpiry.Failed).IsFalse();

      clock.Advance(TimeSpan.FromMinutes(6));

      var issuedAfterExpiry = jwtService.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym-exp",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(10)
      });
      await Assert.That(issuedAfterExpiry.Failed).IsTrue();
      await Assert.That(issuedAfterExpiry.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      var validateAfterKeyExpiry = jwtService.Validate(issuedBeforeExpiry.Success.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256]
      });
      await Assert.That(validateAfterKeyExpiry.Failed).IsTrue();
      await Assert.That(validateAfterKeyExpiry.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      provider.AddOrRotateKey("sym-rev", RandomNumberGenerator.GetBytes(32), makeActive: true);
      provider.RevokeKey("sym-rev");

      await Assert.That(() => provider.AddOrRotateKey("sym-rev", RandomNumberGenerator.GetBytes(32), makeActive: true))
         .Throws<InvalidOperationException>();

      await Assert.That(() => provider.AddOrRotateKey("sym-past", RandomNumberGenerator.GetBytes(32), makeActive: false, expiresAtUtc: clock.GetUtcNow()))
         .Throws<ArgumentOutOfRangeException>();

      await Assert.That(() => provider.AddOrRotateKey("bad\r\nid", RandomNumberGenerator.GetBytes(32)))
         .Throws<ArgumentException>();
   }

   [Test]
   public async Task AsymmetricKeyProviderRejectsNonNistCurvesSpoofedPemCommentsTorsionEd25519AndRevokedResurrection()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock);

      using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var publicPem = ec.ExportSubjectPublicKeyInfoPem();
      var spoofedPem = "# NOT A PRIVATE KEY\n" + publicPem;
      var info = provider.ImportEcdsaPem("spoofed-pub", spoofedPem.AsSpan(), makeActive: true);
      await Assert.That(info.IsActive).IsFalse();

      var jwt = new JwtTokenService(asymmetricKeyProvider: provider, timeProvider: clock);
      var signWithPublic = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         KeyId = "spoofed-pub",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(signWithPublic.Failed).IsTrue();
      await Assert.That(signWithPublic.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      using var brainpoolOrK1 = ECDsa.Create(ECCurve.CreateFromOid(new Oid("1.3.132.0.10")));
      var secp256k1Pem = brainpoolOrK1.ExportPkcs8PrivateKeyPem();
      await Assert.That(() => provider.ImportEcdsaPem("non-nist", secp256k1Pem.AsSpan()))
         .Throws<ArgumentException>();

      var zeroPoint = new byte[32];
      await Assert.That(() => provider.ImportEd25519PublicKey("torsion-ed", zeroPoint))
         .Throws<ArgumentException>();

      provider.GenerateKey("ed-live", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      using var otherEd = new InMemoryAsymmetricTokenKeyProvider(clock);
      var otherPub = otherEd.GenerateKey("other", AsymmetricKeyAlgorithm.Ed25519, makeActive: true).PublicKeyBytes;

      await Assert.That(() => provider.ImportEd25519PublicKey("ed-live", otherPub))
         .Throws<InvalidOperationException>();

      provider.RevokeKey("ed-live");
      await Assert.That(() => provider.GenerateKey("ed-live", AsymmetricKeyAlgorithm.Ed25519, makeActive: true))
         .Throws<InvalidOperationException>();
   }

   [Test]
   public async Task ApiKeyRotationRollsBackNewKeyOnUpdateFailureAndRejectsReservedCustomEnvironmentLabels()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new FailingUpdateApiKeyStore(TokenError.Revoked("Concurrently revoked."));
      var revocation = new InMemoryTokenRevocationProvider(clock);
      var service = new ApiKeyService(store, pepper, revocation, timeProvider: clock);

      var reservedCustom = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "user-1",
         Environment = ApiKeyEnvironment.Custom,
         CustomEnvironmentLabel = "live"
      });
      await Assert.That(reservedCustom.Failed).IsTrue();
      await Assert.That(reservedCustom.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var original = await service.CreateAsync(new ApiKeyCreateRequest { OwnerId = "user-1" });
      await Assert.That(original.Failed).IsFalse();

      store.FailNextUpdate = true;
      var failedRotate = await service.RotateAsync(original.Success.Record.PublicId, TimeSpan.FromMinutes(10));
      await Assert.That(failedRotate.Failed).IsTrue();

      var allOwnerKeys = await store.ListByOwnerAsync("user-1");
      var activeCount = allOwnerKeys.Count(static k => k.Status == ApiKeyStatus.Active);
      await Assert.That(activeCount).IsEqualTo(1);
      await Assert.That(allOwnerKeys.Single(static k => k.Status == ApiKeyStatus.Active).PublicId)
         .IsEqualTo(original.Success.Record.PublicId);

      var firstRotate = await service.RotateAsync(original.Success.Record.PublicId, TimeSpan.FromMinutes(10));
      await Assert.That(firstRotate.Failed).IsFalse();

      var secondRotateOnRotating = await service.RotateAsync(original.Success.Record.PublicId, TimeSpan.FromMinutes(10));
      await Assert.That(secondRotateOnRotating.Failed).IsTrue();
      await Assert.That(secondRotateOnRotating.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
   }

   [Test]
   public async Task TokenHeaderExtractorRejectsUnicodeWhitespaceC1ControlsAndNonAsciiSmuggling()
   {
      await Assert.That(TokenHeaderExtractor.TryExtractBearer("Bearer abc\u00A0def".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractBearer("Bearer \u00A0abc".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractBearer("Bearer abc\u0085def".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractBearer("Bearer abc\u2028def".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractBearer("Bearer token\u00E9".AsSpan(), out _)).IsFalse();

      await Assert.That(TokenHeaderExtractor.TryExtractApiKey("bsk_live_\u00A0abc".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractApiKey("bsk_live_abc\u0080".AsSpan(), out _)).IsFalse();
      await Assert.That(TokenHeaderExtractor.TryExtractApiKey("\u00A0bsk_live_abc".AsSpan(), out _)).IsFalse();

      var extractedOk = TokenHeaderExtractor.TryExtractBearer("  Bearer   v4.local.abc123  ".AsSpan(), out var bearerSpan);
      var extractedText = extractedOk ? new string(bearerSpan) : string.Empty;
      await Assert.That(extractedOk).IsTrue();
      await Assert.That(extractedText).IsEqualTo("v4.local.abc123");
   }

   [Test]
   public async Task TokenServicesRejectOversizedOrControlCharKeyIdsAndHandleNullOptionalArraysSafely()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var symKeys = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "sym", clock);
      var audit = new CapturingTokenAuditSink();
      var jwtService = new JwtTokenService(symmetricKeyProvider: symKeys, auditSink: audit, timeProvider: clock);
      var pasetoService = new PasetoTokenService(symmetricKeyProvider: symKeys, auditSink: audit, timeProvider: clock);
      var actionService = new ActionTokenService(symKeys, new InMemoryOneTimeTokenConsumptionStore(clock), auditSink: audit, timeProvider: clock);

      var jwtNullArrays = jwtService.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "user-null",
         Lifetime = TimeSpan.FromMinutes(5),
         Audiences = null!,
         Scopes = null!,
         Roles = null!,
         AuthMethods = null!,
         CustomClaims = null!
      });
      await Assert.That(jwtNullArrays.Failed).IsFalse();

      var jwtValNullReq = jwtService.Validate(jwtNullArrays.Success.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         RequiredScopes = null!
      });
      await Assert.That(jwtValNullReq.Failed).IsFalse();

      var pasetoNullArrays = pasetoService.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user-null",
         Lifetime = TimeSpan.FromMinutes(5),
         Scopes = null!,
         Roles = null!,
         AuthMethods = null!,
         CustomClaims = null!
      });
      await Assert.That(pasetoNullArrays.Failed).IsFalse();

      var pasetoValNullReq = pasetoService.Validate(pasetoNullArrays.Success.AsSpan(), new PasetoValidationOptions
      {
         RequiredScopes = null!
      });
      await Assert.That(pasetoValNullReq.Failed).IsFalse();

      var actionNullMeta = actionService.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "user-null",
         Lifetime = TimeSpan.FromMinutes(5),
         Metadata = null!
      });
      await Assert.That(actionNullMeta.Failed).IsFalse();

      var injectedKid = "evil\r\nforged-log-entry";
      var badHeaderJson = $"{{\"alg\":\"HS256\",\"kid\":\"evil\\r\\nforged-log-entry\"}}";
      var badJwt = $"{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(badHeaderJson))}.{Base64Url.EncodeToString("{\"sub\":\"x\"}"u8)}.{Base64Url.EncodeToString(new byte[32])}";
      var badJwtRes = jwtService.Validate(badJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(badJwtRes.Failed).IsTrue();
      await Assert.That(badJwtRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);

      var badFooterJson = $"{{\"kid\":\"{new string('a', 200)}\"}}";
      var badPaseto = $"v4.local.{Base64Url.EncodeToString(new byte[80])}.{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(badFooterJson))}";
      var badPasetoRes = pasetoService.Validate(badPaseto.AsSpan());
      await Assert.That(badPasetoRes.Failed).IsTrue();
      await Assert.That(badPasetoRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidFooter);

      var badAction = $"bsk_act.s.{injectedKid}.{Base64Url.EncodeToString("{\"sub\":\"x\"}"u8)}.{Base64Url.EncodeToString(new byte[32])}";
      var badActionRes = actionService.Validate(badAction.AsSpan(), new ActionTokenVerificationRequest { ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin });
      await Assert.That(badActionRes.Failed).IsTrue();
      await Assert.That(badActionRes.Error.Code).IsEqualTo(TokenErrorCode.MalformedToken);

      await Assert.That(audit.Snapshot().Any(e => e.KeyId is not null && (e.KeyId.Contains('\r') || e.KeyId.Length > 128))).IsFalse();
   }

   [Test]
   public async Task AsymmetricHeaderResolutionSkipsExpiredActiveKeyAndSecretsProvidersValidateKeyNames()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var asymKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      asymKeys.GenerateKey("ed-exp", AsymmetricKeyAlgorithm.Ed25519, makeActive: true, lifetime: TimeSpan.FromMinutes(1));

      var jwtService = new JwtTokenService(asymmetricKeyProvider: asymKeys, timeProvider: clock);
      var pasetoService = new PasetoTokenService(asymmetricKeyProvider: asymKeys, timeProvider: clock);

      clock.Advance(TimeSpan.FromMinutes(2));

      var jwtRes = jwtService.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(jwtRes.Failed).IsTrue();
      await Assert.That(jwtRes.Error.Code is TokenErrorCode.KeyNotFound or TokenErrorCode.KeyExpired).IsTrue();

      var pasetoRes = pasetoService.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Public,
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(pasetoRes.Failed).IsTrue();
      await Assert.That(pasetoRes.Error.Code is TokenErrorCode.KeyNotFound or TokenErrorCode.KeyExpired).IsTrue();

      using var symRing = new InMemoryKeyRing(clock);
      using var asymRing = new AsymmetricSigningKeyRing(clock);

      await Assert.That(() => new SecretsSymmetricTokenKeyProvider(symRing, "bad key\r\n", KeyPurpose.SymmetricSigning))
         .Throws<ArgumentException>();
      await Assert.That(() => new SecretsAsymmetricTokenKeyProvider(asymRing, "bad.key "))
         .Throws<ArgumentException>();
   }

   [Test]
   public async Task TotpConsumedRecoveryCodeCountsTowardLockoutBuildOtpAuthUriValidatesAndResetPreservesActiveLockout()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      var replayStore = new InMemoryMfaReplayStore(clock);
      var totpOpts = new TotpOptions
      {
         MaxFailedAttempts = 2,
         LockoutDuration = TimeSpan.FromMinutes(10)
      };
      var totp = new TotpService(replayStore, timeProvider: clock, defaultOptions: totpOpts);

      var batch = totp.GenerateRecoveryCodes(count: 2).Success;
      var firstUse = totp.VerifyRecoveryCode(batch.PlaintextCodes[0].AsSpan(), batch.HashedCodes, "user-rec");
      await Assert.That(firstUse.Failed).IsFalse();

      batch.HashedCodes[firstUse.Success] = batch.HashedCodes[firstUse.Success] with
      {
         IsConsumed = true,
         ConsumedAtUtc = clock.GetUtcNow()
      };

      var replay1 = totp.VerifyRecoveryCode(batch.PlaintextCodes[0].AsSpan(), batch.HashedCodes, "user-rec");
      await Assert.That(replay1.Failed).IsTrue();
      await Assert.That(replay1.Error.Code).IsEqualTo(TokenErrorCode.AlreadyConsumed);

      var replay2 = totp.VerifyRecoveryCode(batch.PlaintextCodes[0].AsSpan(), batch.HashedCodes, "user-rec");
      await Assert.That(replay2.Failed).IsTrue();
      await Assert.That(replay2.Error.Code).IsEqualTo(TokenErrorCode.LockedOut);

      await Assert.That(replayStore.IsLockedOut("user-rec", clock.GetUtcNow(), out _)).IsTrue();
      replayStore.ResetFailures("user-rec");
      await Assert.That(replayStore.IsLockedOut("user-rec", clock.GetUtcNow(), out _)).IsTrue();

      await Assert.That(() => TotpService.BuildOtpAuthUri("Beskar", "alice", "JBSWY3DPEHPK3PXP", new TotpOptions { Digits = 7 }))
         .Throws<ArgumentException>();
      await Assert.That(() => TotpService.BuildOtpAuthUri("Beskar", "alice", "NOT-VALID-BASE32!!!"))
         .Throws<ArgumentException>();
   }

   [Test]
   public async Task AspNetCoreMiddlewareValidatesOptionsRejectsUnhandledApiKeyHeaderAndEmitsSecurityHeaders()
   {
      await Assert.That(() => new BeskarTokenAuthenticationMiddleware(
         static _ => Task.CompletedTask,
         options: new BeskarTokenAuthOptions { ApiKeyHeaderName = "Authorization" }))
         .Throws<ArgumentException>();

      await Assert.That(() => new BeskarTokenAuthenticationMiddleware(
         static _ => Task.CompletedTask,
         options: new BeskarTokenAuthOptions { ApiKeyHeaderName = "X-Bad\r\nHeader" }))
         .Throws<ArgumentException>();

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var asymKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      asymKeys.GenerateKey("ed-1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      var jwtService = new JwtTokenService(asymmetricKeyProvider: asymKeys, timeProvider: clock);

      var builder = WebApplication.CreateSlimBuilder();
      builder.Logging.ClearProviders();
      builder.WebHost.UseUrls("http://127.0.0.1:0");
      builder.Services.AddSingleton<Contracts.Interfaces.IJwtTokenService>(jwtService);

      await using var app = builder.Build();
      app.UseBeskarTokens(new BeskarTokenAuthOptions { RejectInvalidCredentialsImmediately = true });
      app.MapBeskarJwks();
      app.MapGet("/ping", static () => Results.Ok("pong"));

      await app.StartAsync();

      try
      {
         using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

         using var apiKeyReq = new HttpRequestMessage(HttpMethod.Get, "/ping");
         apiKeyReq.Headers.Add("X-Api-Key", "bsk_live_anything1234567890");
         using var apiKeyResp = await client.SendAsync(apiKeyReq);
         await Assert.That(apiKeyResp.StatusCode).IsEqualTo(HttpStatusCode.Unauthorized);
         await Assert.That(apiKeyResp.Headers.WwwAuthenticate.Any(static h => string.Equals(h.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase))).IsTrue();
         await Assert.That(apiKeyResp.Headers.TryGetValues("X-Content-Type-Options", out var nosniff) && nosniff.Contains("nosniff")).IsTrue();
         await Assert.That(apiKeyResp.Headers.CacheControl?.NoStore).IsTrue();

         using var jwksResp = await client.GetAsync("/.well-known/jwks.json");
         await Assert.That(jwksResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(jwksResp.Headers.TryGetValues("X-Content-Type-Options", out var jwksNosniff) && jwksNosniff.Contains("nosniff")).IsTrue();
      }
      finally
      {
         await app.StopAsync();
      }
   }

   [Test]
   public async Task SecretsConcurrentRotationDuringJwtSigningRemainsZeroDowntime()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("rot-jwt-ec", SigningAlgorithm.EcdsaP256Sha256);

      var provider = new SecretsAsymmetricTokenKeyProvider(asymRing, "rot-jwt-ec");
      var jwt = new JwtTokenService(asymmetricKeyProvider: provider, timeProvider: clock);

      using var gate = new ManualResetEventSlim(false);
      var issued = new ConcurrentBag<string>();
      var failures = 0;
      var workers = new Task[4];

      for (var w = 0; w < workers.Length; w++)
      {
         workers[w] = Task.Run(() =>
         {
            gate.Wait();

            for (var i = 0; i < 15; i++)
            {
               var res = jwt.Issue(new JwtIssueRequest
               {
                  Algorithm = JwtAlgorithm.ES256,
                  Subject = "rot-user",
                  Lifetime = TimeSpan.FromMinutes(10)
               });

               if (res.Failed)
               {
                  Interlocked.Increment(ref failures);
               }
               else
               {
                  issued.Add(res.Success);
               }
            }
         });
      }

      var rotator = Task.Run(() =>
      {
         gate.Wait();
         asymRing.RotateKey("rot-jwt-ec");
         asymRing.RotateKey("rot-jwt-ec");
      });

      gate.Set();
      await Task.WhenAll([.. workers, rotator]);

      await Assert.That(failures).IsEqualTo(0);
      await Assert.That(issued.Count).IsEqualTo(60);

      foreach (var tok in issued)
      {
         var valid = jwt.Validate(tok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES256] });
         await Assert.That(valid.Failed).IsFalse();
      }
   }
}
