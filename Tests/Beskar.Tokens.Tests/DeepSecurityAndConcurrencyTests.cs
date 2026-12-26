using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Secrets;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class DeepSecurityAndConcurrencyTests
{
   [Test]
   public async Task ApiKeyConcurrentValidateAndRevokeNeverResurrectsRevokedKey()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InMemoryApiKeyStore();
      var service = new ApiKeyService(
         store,
         pepper,
         revocationProvider: null,
         timeProvider: clock,
         options: new ApiKeyOptions { LastUsedUpdateInterval = TimeSpan.Zero });

      var created = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "owner-race",
         Environment = ApiKeyEnvironment.Live,
         Scopes = ["orders:read"]
      });

      await Assert.That(created.Failed).IsFalse();
      var rawKey = created.Success.PlaintextKey;
      var publicId = created.Success.Record.PublicId;

      using var gate = new ManualResetEventSlim(false);
      var tasks = new Task[17];

      for (var i = 0; i < 16; i++)
      {
         tasks[i] = Task.Run(async () =>
         {
            gate.Wait();

            for (var iter = 0; iter < 50; iter++)
            {
               await service.ValidateAsync(rawKey.AsMemory());
            }
         });
      }

      tasks[16] = Task.Run(async () =>
      {
         gate.Wait();
         await service.RevokeAsync(publicId);
      });

      gate.Set();
      await Task.WhenAll(tasks);

      var stored = await store.FindByPublicIdAsync(publicId);
      await Assert.That(stored).IsNotNull();
      await Assert.That(stored!.Status).IsEqualTo(ApiKeyStatus.Revoked);
      await Assert.That(stored.RevokedAtUtc).IsNotNull();

      var postRevoke = await service.ValidateAsync(rawKey.AsMemory());
      await Assert.That(postRevoke.Failed).IsTrue();
      await Assert.That(postRevoke.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
   }

   [Test]
   public async Task ApiKeyPrefixTamperWithWrongSecretDoesNotLeakPrefixExistence()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var store = new InMemoryApiKeyStore();
      var service = new ApiKeyService(store, pepper, timeProvider: clock);

      var created = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "owner-oracle",
         Environment = ApiKeyEnvironment.Live
      });

      await Assert.That(created.Failed).IsFalse();
      var parts = created.Success.PlaintextKey.Split('_');
      var realSecret = parts[3][..^6];

      var wrongSecretBody = $"bsk_test_{parts[2]}_WrongSecretValue1234567890abcdef";
      var wrongSecretWithValidCrc = wrongSecretBody + ComputeBase62Crc(wrongSecretBody);
      var oracleRes = await service.ValidateAsync(wrongSecretWithValidCrc.AsMemory());
      await Assert.That(oracleRes.Failed).IsTrue();
      await Assert.That(oracleRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var rightSecretBody = $"bsk_test_{parts[2]}_{realSecret}";
      var rightSecretWithValidCrc = rightSecretBody + ComputeBase62Crc(rightSecretBody);
      var tamperRes = await service.ValidateAsync(rightSecretWithValidCrc.AsMemory());
      await Assert.That(tamperRes.Failed).IsTrue();
      await Assert.That(tamperRes.Error.Code).IsEqualTo(TokenErrorCode.PrefixMismatch);

      var badSecretChars = $"bsk_live_{parts[2]}_bad!charSecretValue123456789000";
      await Assert.That(ApiKeyParser.TryParse(badSecretChars.AsSpan(), out _, out var errCode)).IsFalse();
      await Assert.That(errCode).IsEqualTo(TokenErrorCode.MalformedToken);
   }

   [Test]
   public async Task StrictJsonClaimsEnforcesProtocolTimestampsAndHandlesOverflowAndNonFiniteNumbers()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var symKey = new byte[32];
      RandomNumberGenerator.Fill(symKey);
      using var symProvider = new InMemorySymmetricTokenKeyProvider("k1", symKey, clock);
      var jwt = new JwtTokenService(symProvider, timeProvider: clock);
      var paseto = new PasetoTokenService(symProvider, timeProvider: clock);

      var jwtWithStringExp = BuildRawHs256Jwt(
         symKey,
         "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
         "{\"sub\":\"u1\",\"exp\":\"2027-01-01T00:00:00Z\"}");
      var strExpRes = jwt.Validate(jwtWithStringExp.AsSpan());
      await Assert.That(strExpRes.Failed).IsTrue();
      await Assert.That(strExpRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var jwtWithFloatOverflowExp = BuildRawHs256Jwt(
         symKey,
         "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
         "{\"sub\":\"u1\",\"exp\":1e30}");
      var overflowRes = jwt.Validate(jwtWithFloatOverflowExp.AsSpan());
      await Assert.That(overflowRes.Failed).IsTrue();
      await Assert.That(overflowRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var jwtWithMaxYearExp = BuildRawHs256Jwt(
         symKey,
         "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
         "{\"sub\":\"u1\",\"exp\":253402300799}");
      var maxYearRes = jwt.Validate(jwtWithMaxYearExp.AsSpan(), new JwtValidationOptions { ClockSkew = TimeSpan.FromSeconds(30) });
      await Assert.That(maxYearRes.Failed).IsFalse();

      var issuedNonFinite = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "u1",
         Lifetime = TimeSpan.FromMinutes(10),
         CustomClaims =
         [
            new TokenClaim("nanClaim", "NaN", TokenClaimValueKind.Number),
            new TokenClaim("infClaim", "Infinity", TokenClaimValueKind.Number)
         ]
      });

      await Assert.That(issuedNonFinite.Failed).IsFalse();
      var validatedNonFinite = jwt.Validate(issuedNonFinite.Success!.AsSpan());
      await Assert.That(validatedNonFinite.Failed).IsFalse();
      await Assert.That(validatedNonFinite.Success!.CustomClaims.Length).IsEqualTo(2);

      var nanClaim = validatedNonFinite.Success.CustomClaims.Single(static c => c.Name == "nanClaim");
      var infClaim = validatedNonFinite.Success.CustomClaims.Single(static c => c.Name == "infClaim");

      await Assert.That(nanClaim.Value).IsEqualTo("NaN");
      await Assert.That(nanClaim.Kind).IsEqualTo(TokenClaimValueKind.String);
      await Assert.That(infClaim.Value).IsEqualTo("Infinity");
      await Assert.That(infClaim.Kind).IsEqualTo(TokenClaimValueKind.String);

      var pasetoNumericExp = EncryptRawPasetoV4Local(
         symKey,
         "{\"sub\":\"u1\",\"exp\":1900000000}",
         "{\"kid\":\"k1\"}");
      var pNumRes = paseto.Validate(pasetoNumericExp.AsSpan());
      await Assert.That(pNumRes.Failed).IsTrue();
      await Assert.That(pNumRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var pasetoLooseDate = EncryptRawPasetoV4Local(
         symKey,
         "{\"sub\":\"u1\",\"exp\":\"12/23/2027\"}",
         "{\"kid\":\"k1\"}");
      await Assert.That(paseto.Validate(pasetoLooseDate.AsSpan()).Failed).IsTrue();

      var pasetoOffsetless = EncryptRawPasetoV4Local(
         symKey,
         "{\"sub\":\"u1\",\"exp\":\"2027-01-01T00:00:00\"}",
         "{\"kid\":\"k1\"}");
      await Assert.That(paseto.Validate(pasetoOffsetless.AsSpan()).Failed).IsTrue();

      var pasetoValidOffset = EncryptRawPasetoV4Local(
         symKey,
         "{\"sub\":\"u1\",\"exp\":\"2027-01-01T02:00:00+02:00\"}",
         "{\"kid\":\"k1\"}");
      var pOffsetRes = paseto.Validate(pasetoValidOffset.AsSpan());
      await Assert.That(pOffsetRes.Failed).IsFalse();

      var pasetoNonStringKid = EncryptRawPasetoV4Local(
         symKey,
         "{\"sub\":\"u1\",\"exp\":\"2027-01-01T00:00:00Z\"}",
         "{\"kid\":123}");
      var pKidRes = paseto.Validate(pasetoNonStringKid.AsSpan());
      await Assert.That(pKidRes.Failed).IsTrue();
      await Assert.That(pKidRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidFooter);
   }

   [Test]
   public async Task CidrMatcherRejectsInvalidIpv4MappedPrefixAndNonCanonicalIpv4Forms()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pep", clock);
      var service = new ApiKeyService(new InMemoryApiKeyStore(), pepper, timeProvider: clock);

      var invalidMapped = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "u1",
         AllowedCidrs = ["::ffff:10.0.0.0/16"]
      });

      await Assert.That(invalidMapped.Failed).IsTrue();
      await Assert.That(invalidMapped.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var invalidIntegerIp = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "u1",
         AllowedCidrs = ["167772161/32"]
      });

      await Assert.That(invalidIntegerIp.Failed).IsTrue();

      var invalidOctalIp = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "u1",
         AllowedCidrs = ["010.0.0.1/32"]
      });

      await Assert.That(invalidOctalIp.Failed).IsTrue();

      var validMapped = await service.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "u1",
         AllowedCidrs = ["::ffff:10.0.0.0/104"]
      });

      await Assert.That(validMapped.Failed).IsFalse();

      var matchIpv4 = await service.ValidateAsync(
         validMapped.Success.PlaintextKey.AsMemory(),
         new ApiKeyValidationRequest { RemoteIpAddress = "10.9.8.7" });
      await Assert.That(matchIpv4.Failed).IsFalse();

      var matchMappedIpv6 = await service.ValidateAsync(
         validMapped.Success.PlaintextKey.AsMemory(),
         new ApiKeyValidationRequest { RemoteIpAddress = "::ffff:10.9.8.7" });
      await Assert.That(matchMappedIpv6.Failed).IsFalse();

      var rejectShortIpv4 = await service.ValidateAsync(
         validMapped.Success.PlaintextKey.AsMemory(),
         new ApiKeyValidationRequest { RemoteIpAddress = "10.1" });
      await Assert.That(rejectShortIpv4.Failed).IsTrue();
      await Assert.That(rejectShortIpv4.Error.Code).IsEqualTo(TokenErrorCode.OriginNotAllowed);

      var rejectOutside = await service.ValidateAsync(
         validMapped.Success.PlaintextKey.AsMemory(),
         new ApiKeyValidationRequest { RemoteIpAddress = "11.0.0.1" });
      await Assert.That(rejectOutside.Failed).IsTrue();
      await Assert.That(rejectOutside.Error.Code).IsEqualTo(TokenErrorCode.OriginNotAllowed);
   }

   [Test]
   public async Task TotpConcurrentReplayRaceAllowsExactlyOneAndEnforcesLockoutAndBoundedFailClosed()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var replayStore = new InMemoryMfaReplayStore(clock, maxSubjects: 64, failClosedOnActiveEviction: true);
      using var pepper = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "rec", clock);
      var totp = new TotpService(
         replayStore,
         pepper,
         timeProvider: clock,
         defaultOptions: new TotpOptions { MaxFailedAttempts = 3, LockoutDuration = TimeSpan.FromMinutes(10) });

      var secret = new byte[20];
      RandomNumberGenerator.Fill(secret);
      var codeBuf = new char[6];
      await Assert.That(totp.TryComputeTotp(secret, codeBuf, out _, clock.GetUtcNow())).IsTrue();
      var validCode = new string(codeBuf);

      using var gate = new ManualResetEventSlim(false);
      var successCount = 0;
      var replayCount = 0;
      var tasks = new Task[32];

      for (var i = 0; i < 32; i++)
      {
         tasks[i] = Task.Run(() =>
         {
            gate.Wait();
            var res = totp.VerifyTotp(secret, validCode.AsSpan(), "race-user");

            if (!res.Failed)
            {
               Interlocked.Increment(ref successCount);
            }
            else if (res.Error.Code == TokenErrorCode.ReplayDetected)
            {
               Interlocked.Increment(ref replayCount);
            }
         });
      }

      gate.Set();
      await Task.WhenAll(tasks);

      await Assert.That(successCount).IsEqualTo(1);
      await Assert.That(replayCount).IsEqualTo(31);

      var bad1 = totp.VerifyTotp(secret, "abcdef".AsSpan(), "fmt-lock-user");
      var bad2 = totp.VerifyTotp(secret, "abcdef".AsSpan(), "fmt-lock-user");
      var bad3 = totp.VerifyTotp(secret, "abcdef".AsSpan(), "fmt-lock-user");
      await Assert.That(bad1.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
      await Assert.That(bad2.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);
      await Assert.That(bad3.Error.Code).IsEqualTo(TokenErrorCode.LockedOut);

      var oversizedSaltBatch = new HashedRecoveryCode[]
      {
         new("id-1", new byte[500_000], new byte[32], false, null, "rec-v1")
      };
      var oversizedRes = totp.VerifyRecoveryCode("ABCD-EFGH-JKLM".AsSpan(), oversizedSaltBatch, "salt-user");
      await Assert.That(oversizedRes.Failed).IsTrue();
      await Assert.That(oversizedRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidCode);

      var batch = totp.GenerateRecoveryCodes(count: 2).Success;
      pepper.RevokeKey("rec-v1");
      var revokedPepperRes = totp.VerifyRecoveryCode(batch.PlaintextCodes[0].AsSpan(), batch.HashedCodes, "revoked-pep-user");
      await Assert.That(revokedPepperRes.Failed).IsTrue();
      await Assert.That(revokedPepperRes.Error.Code).IsEqualTo(TokenErrorCode.KeyRevoked);
      await Assert.That(replayStore.IsLockedOut("revoked-pep-user", clock.GetUtcNow(), out _)).IsFalse();

      for (var i = 0; i < 80; i++)
      {
         replayStore.RecordFailure($"flood-{i.ToString(CultureInfo.InvariantCulture)}", 3, TimeSpan.FromMinutes(10), clock.GetUtcNow());
      }

      await Assert.That(replayStore.IsLockedOut("brand-new-subject", clock.GetUtcNow(), out _)).IsTrue();
      clock.Advance(TimeSpan.FromMinutes(16));
      await Assert.That(replayStore.IsLockedOut("brand-new-subject", clock.GetUtcNow(), out _)).IsFalse();
   }

   [Test]
   public async Task ActionTokenRejectsTamperedPayloadInvariantsAndAuditsPeekVsConsumeDistinctly()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var masterKey = new byte[32];
      RandomNumberGenerator.Fill(masterKey);
      using var keyProvider = new InMemorySymmetricTokenKeyProvider("act1", masterKey, clock);
      var auditSink = new CapturingTokenAuditSink();
      var service = new ActionTokenService(
         keyProvider,
         new InMemoryOneTimeTokenConsumptionStore(clock),
         auditSink: auditSink,
         timeProvider: clock);

      var issued = service.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "u-1",
         Lifetime = TimeSpan.FromMinutes(15)
      });

      await Assert.That(issued.Failed).IsFalse();

      var peek = service.Validate(issued.Success.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification,
         Consume = false
      });

      await Assert.That(peek.Failed).IsFalse();

      var consumed = service.Validate(issued.Success.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.EmailVerification,
         Consume = true
      });

      await Assert.That(consumed.Failed).IsFalse();

      var events = auditSink.Snapshot();
      await Assert.That(events.Any(static e => e.Action == TokenAuditAction.ActionTokenValidated)).IsTrue();
      await Assert.That(events.Any(static e => e.Action == TokenAuditAction.ActionTokenConsumed)).IsTrue();

      var negTicksToken = BuildSignedActionToken(
         masterKey,
         "bsk_act.s.act1",
         "{\"jti\":\"t1\",\"pur\":1,\"sub\":\"u1\",\"iat\":-10,\"exp\":999999999999999999,\"su\":true,\"mu\":1}");
      var negRes = service.Validate(negTicksToken.AsSpan(), new ActionTokenVerificationRequest { ExpectedPurpose = ActionTokenPurpose.EmailVerification });
      await Assert.That(negRes.Failed).IsTrue();
      await Assert.That(negRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var badPurposeToken = BuildSignedActionToken(
         masterKey,
         "bsk_act.s.act1",
         $"{{\"jti\":\"t2\",\"pur\":250,\"sub\":\"u1\",\"iat\":{clock.GetUtcNow().UtcTicks.ToString(CultureInfo.InvariantCulture)},\"exp\":{clock.GetUtcNow().AddMinutes(5).UtcTicks.ToString(CultureInfo.InvariantCulture)},\"su\":true,\"mu\":1}}");
      var badPurRes = service.Validate(badPurposeToken.AsSpan(), new ActionTokenVerificationRequest { ExpectedPurpose = ActionTokenPurpose.EmailVerification });
      await Assert.That(badPurRes.Failed).IsTrue();
      await Assert.That(badPurRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var badSingleUseToken = BuildSignedActionToken(
         masterKey,
         "bsk_act.s.act1",
         $"{{\"jti\":\"t3\",\"pur\":1,\"sub\":\"u1\",\"iat\":{clock.GetUtcNow().UtcTicks.ToString(CultureInfo.InvariantCulture)},\"exp\":{clock.GetUtcNow().AddMinutes(5).UtcTicks.ToString(CultureInfo.InvariantCulture)},\"su\":true,\"mu\":5}}");
      var badSuRes = service.Validate(badSingleUseToken.AsSpan(), new ActionTokenVerificationRequest { ExpectedPurpose = ActionTokenPurpose.EmailVerification });
      await Assert.That(badSuRes.Failed).IsTrue();
      await Assert.That(badSuRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
   }

   [Test]
   public async Task AsymmetricKeyProviderRejectsPublicOnlyPemSigningWithoutDemotingActiveKeyAndJwksOmitsGenericRsaAlg()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.GenerateKey("ec-priv", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      asym.GenerateKey("rsa-priv", AsymmetricKeyAlgorithm.Rsa2048, makeActive: true);
      asym.GenerateKey("ed-priv", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      using var verifyOnlyEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var ecPubPem = verifyOnlyEc.ExportSubjectPublicKeyInfoPem();
      var importedPubInfo = asym.ImportEcdsaPem("ec-pub", ecPubPem.AsSpan(), makeActive: true);
      await Assert.That(importedPubInfo.IsActive).IsFalse();

      using var verifyOnlyRsa = RSA.Create(2048);
      var rsaPubPem = verifyOnlyRsa.ExportSubjectPublicKeyInfoPem();
      var importedRsaInfo = asym.ImportRsaPem("rsa-pub", rsaPubPem.AsSpan(), makeActive: true);
      await Assert.That(importedRsaInfo.IsActive).IsFalse();

      var jwt = new JwtTokenService(asymmetricKeyProvider: asym, timeProvider: clock);

      var defaultIssue = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         Subject = "u1",
         Lifetime = TimeSpan.FromMinutes(10)
      });

      await Assert.That(defaultIssue.Failed).IsFalse();
      await Assert.That(jwt.PeekHeader(defaultIssue.Success.AsSpan()).Success.KeyId).IsEqualTo("ec-priv");

      var signWithPub = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         KeyId = "ec-pub",
         Subject = "u1",
         Lifetime = TimeSpan.FromMinutes(10)
      });

      await Assert.That(signWithPub.Failed).IsTrue();
      await Assert.That(signWithPub.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      var jwksJson = jwt.ExportJwksJson();
      using var doc = JsonDocument.Parse(jwksJson);
      var keys = doc.RootElement.GetProperty("keys");
      var sawRsaWithoutAlg = false;
      var sawEcWithEs256 = false;
      var sawEdWithEdDsa = false;

      foreach (var entry in keys.EnumerateArray())
      {
         var kty = entry.GetProperty("kty").GetString();

         if (kty == "RSA")
         {
            await Assert.That(entry.TryGetProperty("alg", out _)).IsFalse();
            sawRsaWithoutAlg = true;
         }
         else if (kty == "EC" && entry.GetProperty("alg").GetString() == "ES256")
         {
            sawEcWithEs256 = true;
         }
         else if (kty == "OKP" && entry.GetProperty("alg").GetString() == "EdDSA")
         {
            sawEdWithEdDsa = true;
         }
      }

      await Assert.That(sawRsaWithoutAlg).IsTrue();
      await Assert.That(sawEcWithEs256).IsTrue();
      await Assert.That(sawEdWithEdDsa).IsTrue();
   }

   [Test]
   public async Task TokenRevocationConcurrentEvictionNeverFailsOpen()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var store = new InMemoryTokenRevocationProvider(clock, maxEntries: 64, failClosedOnActiveEviction: true);
      var exp = clock.GetUtcNow().AddMinutes(10);

      for (var i = 0; i < 64; i++)
      {
         store.Revoke($"seed-{i.ToString(CultureInfo.InvariantCulture)}", exp);
      }

      var sawFailOpen = 0;
      using var gate = new ManualResetEventSlim(false);
      var tasks = new Task[16];

      for (var t = 0; t < 8; t++)
      {
         var tid = t;
         tasks[t] = Task.Run(() =>
         {
            gate.Wait();

            for (var i = 0; i < 32; i++)
            {
               store.Revoke($"add-{tid.ToString(CultureInfo.InvariantCulture)}-{i.ToString(CultureInfo.InvariantCulture)}", exp);
            }
         });
      }

      for (var t = 8; t < 16; t++)
      {
         tasks[t] = Task.Run(() =>
         {
            gate.Wait();

            for (var iter = 0; iter < 50; iter++)
            {
               for (var i = 0; i < 64; i++)
               {
                  if (!store.IsRevoked($"seed-{i.ToString(CultureInfo.InvariantCulture)}".AsSpan()))
                  {
                     Interlocked.Exchange(ref sawFailOpen, 1);
                  }
               }
            }
         });
      }

      gate.Set();
      await Task.WhenAll(tasks);

      await Assert.That(sawFailOpen).IsEqualTo(0);
      await Assert.That(store.EvictedActiveCount).IsGreaterThan(0L);
   }

   [Test]
   public async Task AuditSinkPriorityBurstPreventsRoutineStarvationAndLeaksZeroSecrets()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();

      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var memSink = provider.GetRequiredService<InMemoryAuditSink>();

      await using var auditSink = new BeskarTokensAuditSink(
         recorder,
         new TokenAuditOptions
         {
            AuditSuccessfulValidations = true,
            MaxQueuedEvents = 512
         });

      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "aud", clock);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym, auditSink: auditSink, timeProvider: clock);
      var jwt = new JwtTokenService(sym, auditSink: auditSink, timeProvider: clock);
      var totp = new TotpService(new InMemoryMfaReplayStore(clock), sym, auditSink: auditSink, timeProvider: clock);
      var actions = new ActionTokenService(sym, new InMemoryOneTimeTokenConsumptionStore(clock), auditSink: auditSink, timeProvider: clock);

      var issuedKey = (await apiKeys.CreateAsync(new ApiKeyCreateRequest { OwnerId = "sec-u1" })).Success!;
      var issuedJwt = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.HS256, Subject = "sec-u1", Lifetime = TimeSpan.FromMinutes(10) }).Success!;
      var enrolled = totp.CreateEnrollment("Beskar", "sec-u1@example.com").Success!;
      var recBatch = totp.GenerateRecoveryCodes(count: 2).Success!;
      var action = actions.Issue(new ActionTokenRequest { Purpose = ActionTokenPurpose.PasswordReset, SubjectId = "sec-u1", Lifetime = TimeSpan.FromMinutes(10) }).Success!;

      for (var i = 0; i < 120; i++)
      {
         jwt.Validate("bad.jwt.token".AsSpan());
      }

      await apiKeys.ValidateAsync(issuedKey.PlaintextKey.AsMemory());
      jwt.Validate(issuedJwt.AsSpan());
      totp.VerifyRecoveryCode(recBatch.PlaintextCodes[0].AsSpan(), recBatch.HashedCodes, "sec-u1");
      actions.Validate(action.Token.AsSpan(), new ActionTokenVerificationRequest { ExpectedPurpose = ActionTokenPurpose.PasswordReset });

      await auditSink.FlushAsync();

      await Assert.That(auditSink.TotalRecorded).IsGreaterThan(100L);
      await Assert.That(auditSink.TotalFailed).IsEqualTo(0L);

      var entries = memSink.Snapshot();
      var keySecret = issuedKey.PlaintextKey.Split('_')[3];
      var jwtSig = issuedJwt.Split('.')[2];
      var secretsToExclude = new[]
      {
         issuedKey.PlaintextKey,
         keySecret,
         issuedJwt,
         jwtSig,
         enrolled.SecretBase32,
         recBatch.PlaintextCodes[0],
         action.Token
      };

      for (var i = 0; i < entries.Count; i++)
      {
         var serialized = (entries[i].Message ?? string.Empty)
            + "|"
            + (entries[i].TargetId ?? string.Empty)
            + "|"
            + (entries[i].PayloadJson ?? string.Empty);

         for (var s = 0; s < secretsToExclude.Length; s++)
         {
            await Assert.That(serialized.Contains(secretsToExclude[s], StringComparison.Ordinal)).IsFalse();
         }
      }

      var orderedSink = new OrderedBlockingAuditSink();
      var burstServices = new ServiceCollection();
      burstServices.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder);
      burstServices.AddSingleton<IAuditSink>(orderedSink);

      await using var burstProvider = burstServices.BuildServiceProvider();
      var burstRecorder = burstProvider.GetRequiredService<IAuditRecorder>();

      await using var burstAuditSink = new BeskarTokensAuditSink(
         burstRecorder,
         new TokenAuditOptions
         {
            AuditSuccessfulValidations = true,
            MaxQueuedEvents = 128
         });

      var burstJwt = new JwtTokenService(sym, auditSink: burstAuditSink, timeProvider: clock);
      burstJwt.Validate("bad.jwt.token".AsSpan());
      await orderedSink.WaitUntilEnteredAsync(TimeSpan.FromSeconds(5));

      for (var i = 0; i < 40; i++)
      {
         burstJwt.Validate("bad.jwt.token".AsSpan());
      }

      burstJwt.Validate(issuedJwt.AsSpan());
      burstJwt.Validate(issuedJwt.AsSpan());

      orderedSink.Release();
      await burstAuditSink.FlushAsync();

      var recordedCodes = orderedSink.SnapshotEventCodes();
      var firstRoutineIndex = Array.IndexOf(recordedCodes, "auth.JwtValidated");

      await Assert.That(recordedCodes.Length).IsEqualTo(43);
      await Assert.That(firstRoutineIndex).IsGreaterThanOrEqualTo(0);
      await Assert.That(firstRoutineIndex).IsLessThanOrEqualTo(32);
   }

   [Test]
   public async Task SecretsConcurrentRotationDuringPasetoV3SigningRemainsZeroDowntime()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var asymRing = new AsymmetricSigningKeyRing(clock);
      asymRing.CreateKey("rot-ec", SigningAlgorithm.EcdsaP384Sha384);

      var provider = new SecretsAsymmetricTokenKeyProvider(asymRing, "rot-ec");
      var paseto = new PasetoTokenService(asymmetricKeyProvider: provider, timeProvider: clock);

      using var gate = new ManualResetEventSlim(false);
      var issuedTokens = new ConcurrentBag<string>();
      var failures = 0;

      var signers = new Task[4];

      for (var t = 0; t < signers.Length; t++)
      {
         signers[t] = Task.Run(() =>
         {
            gate.Wait();

            for (var i = 0; i < 15; i++)
            {
               var res = paseto.Issue(new PasetoIssueRequest
               {
                  Version = PasetoVersion.V3,
                  Purpose = PasetoPurpose.Public,
                  Subject = "rot-user",
                  Lifetime = TimeSpan.FromMinutes(10)
               });

               if (res.Failed)
               {
                  Interlocked.Increment(ref failures);
               }
               else
               {
                  issuedTokens.Add(res.Success);
               }
            }
         });
      }

      var rotator = Task.Run(() =>
      {
         gate.Wait();
         asymRing.RotateKey("rot-ec");
         asymRing.RotateKey("rot-ec");
      });

      gate.Set();
      await Task.WhenAll([.. signers, rotator]);

      await Assert.That(failures).IsEqualTo(0);
      await Assert.That(issuedTokens.Count).IsEqualTo(60);

      foreach (var tok in issuedTokens)
      {
         var valid = paseto.Validate(tok.AsSpan());
         await Assert.That(valid.Failed).IsFalse();
      }
   }

   private static string BuildRawHs256Jwt(byte[] key, string headerJson, string payloadJson)
   {
      var h = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(headerJson));
      var p = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payloadJson));
      var signingInput = $"{h}.{p}";
      var mac = HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(signingInput));
      var s = Base64Url.EncodeToString(mac);
      return $"{signingInput}.{s}";
   }

   private static string EncryptRawPasetoV4Local(byte[] key32, string payloadJson, string footerJson)
   {
      var nonce = new byte[32];
      RandomNumberGenerator.Fill(nonce);
      return PasetoTokenService.EncryptV4LocalRaw(
         key32,
         nonce,
         Encoding.UTF8.GetBytes(payloadJson),
         Encoding.UTF8.GetBytes(footerJson),
         default);
   }

   private static string BuildSignedActionToken(byte[] masterKey, string headerSegment, string payloadJson)
   {
      var headerUtf8 = Encoding.UTF8.GetBytes(headerSegment);
      var payloadUtf8 = Encoding.UTF8.GetBytes(payloadJson);

      var domainSep = "bsk-action-hmac-v1"u8;
      var info = new byte[domainSep.Length + 1 + headerUtf8.Length];
      domainSep.CopyTo(info);
      info[domainSep.Length] = (byte)':';
      headerUtf8.CopyTo(info, domainSep.Length + 1);

      var derivedKey = new byte[32];
      HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, derivedKey, salt: default, info: info);

      var macInput = new byte[headerUtf8.Length + 1 + payloadUtf8.Length];
      headerUtf8.CopyTo(macInput, 0);
      macInput[headerUtf8.Length] = (byte)'.';
      payloadUtf8.CopyTo(macInput, headerUtf8.Length + 1);

      var mac = HMACSHA256.HashData(derivedKey, macInput);
      return $"{headerSegment}.{Base64Url.EncodeToString(payloadUtf8)}.{Base64Url.EncodeToString(mac)}";
   }

   private static string ComputeBase62Crc(string ascii)
   {
      const string alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
      var crc = 0xFFFF_FFFFu;

      for (var i = 0; i < ascii.Length; i++)
      {
         var b = (byte)ascii[i];
         crc ^= b;

         for (var bit = 0; bit < 8; bit++)
         {
            crc = (crc & 1u) != 0 ? (crc >> 1) ^ 0xEDB8_8320u : crc >> 1;
         }
      }

      crc ^= 0xFFFF_FFFFu;
      var chars = new char[6];

      for (var i = 5; i >= 0; i--)
      {
         chars[i] = alphabet[(int)(crc % 62u)];
         crc /= 62u;
      }

      return new string(chars);
   }
}
