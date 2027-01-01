using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class KeyLifecycleAndCryptoHardeningTests
{
   [Test]
   public async Task ExpiredAsymmetricKeysAreRejectedForJwtPasetoVerificationAndExcludedFromJwks()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      var edInfo = asym.GenerateKey("ed-exp-1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true, lifetime: TimeSpan.FromMinutes(5));
      asym.GenerateKey("ec384-exp-1", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true, lifetime: TimeSpan.FromMinutes(5));

      using var externalVerifier = new InMemoryAsymmetricTokenKeyProvider(clock);
      externalVerifier.ImportEd25519PublicKey("ed-ext-1", edInfo.PublicKeyBytes, lifetime: TimeSpan.FromMinutes(5));

      var jwt = new JwtTokenService(asymmetricKeyProvider: asym, timeProvider: clock);
      var paseto = new PasetoTokenService(asymmetricKeyProvider: asym, timeProvider: clock);

      var issuedJwt = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         KeyId = "ed-exp-1",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(30)
      });
      await Assert.That(issuedJwt.Failed).IsFalse();

      var issuedV4 = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Public,
         KeyId = "ed-exp-1",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(30)
      });
      await Assert.That(issuedV4.Failed).IsFalse();

      var issuedV3 = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         KeyId = "ec384-exp-1",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(30)
      });
      await Assert.That(issuedV3.Failed).IsFalse();

      var data = "payload-bytes"u8.ToArray();
      var edSig = new byte[64];
      var signEd = asym.TrySignJwt(JwtAlgorithm.EdDSA, data, edSig, out var edSigLen, "ed-exp-1");
      await Assert.That(signEd.Failed).IsFalse();
      await Assert.That(edSigLen).IsEqualTo(64);

      var preExpiryExt = externalVerifier.TryVerifyJwt(JwtAlgorithm.EdDSA, "ed-ext-1".AsSpan(), data, edSig);
      await Assert.That(preExpiryExt.Failed).IsFalse();

      await Assert.That(asym.GetPublicKeys().Count).IsEqualTo(2);

      clock.Advance(TimeSpan.FromMinutes(6));

      var jwtAfter = jwt.Validate(issuedJwt.Success.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.EdDSA]
      });
      await Assert.That(jwtAfter.Failed).IsTrue();
      await Assert.That(jwtAfter.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      var v4After = paseto.Validate(issuedV4.Success.AsSpan(), new PasetoValidationOptions
      {
         AllowedVersions = [PasetoVersion.V4],
         AllowedPurposes = [PasetoPurpose.Public]
      });
      await Assert.That(v4After.Failed).IsTrue();
      await Assert.That(v4After.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      var v3After = paseto.Validate(issuedV3.Success.AsSpan(), new PasetoValidationOptions
      {
         AllowedVersions = [PasetoVersion.V3],
         AllowedPurposes = [PasetoPurpose.Public]
      });
      await Assert.That(v3After.Failed).IsTrue();
      await Assert.That(v3After.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      var keylessJwtAfter = asym.TryVerifyJwt(JwtAlgorithm.EdDSA, ReadOnlySpan<char>.Empty, data, edSig);
      await Assert.That(keylessJwtAfter.Failed).IsTrue();
      await Assert.That(keylessJwtAfter.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var extAfter = externalVerifier.TryVerifyJwt(JwtAlgorithm.EdDSA, "ed-ext-1".AsSpan(), data, edSig);
      await Assert.That(extAfter.Failed).IsTrue();
      await Assert.That(extAfter.Error.Code).IsEqualTo(TokenErrorCode.KeyExpired);

      var extKeylessAfter = externalVerifier.TryVerifyJwt(JwtAlgorithm.EdDSA, ReadOnlySpan<char>.Empty, data, edSig);
      await Assert.That(extKeylessAfter.Failed).IsTrue();

      await Assert.That(asym.GetPublicKeys().Count).IsEqualTo(0);
      using var jwksDoc = JsonDocument.Parse(jwt.ExportJwksJson());
      await Assert.That(jwksDoc.RootElement.GetProperty("keys").GetArrayLength()).IsEqualTo(0);
   }

   [Test]
   public async Task ImportJwksJsonEnforcesAlgorithmRestrictionsAndSkipsEncryptionKeys()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var issuer = new InMemoryAsymmetricTokenKeyProvider(clock);
      issuer.GenerateKey("rsa-1", AsymmetricKeyAlgorithm.Rsa2048, makeActive: true);
      issuer.GenerateKey("ec-1", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      issuer.GenerateKey("ed-1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      var issuerJwt = new JwtTokenService(asymmetricKeyProvider: issuer, timeProvider: clock);
      using var exported = JsonDocument.Parse(issuerJwt.ExportJwksJson());
      var exportedKeys = exported.RootElement.GetProperty("keys");

      string? rsaN = null;
      string? rsaE = null;
      string? ecX = null;
      string? ecY = null;
      string? edX = null;

      foreach (var item in exportedKeys.EnumerateArray())
      {
         var kty = item.GetProperty("kty").GetString();

         if (kty == "RSA")
         {
            rsaN = item.GetProperty("n").GetString();
            rsaE = item.GetProperty("e").GetString();
         }
         else if (kty == "EC")
         {
            ecX = item.GetProperty("x").GetString();
            ecY = item.GetProperty("y").GetString();
         }
         else if (kty == "OKP")
         {
            edX = item.GetProperty("x").GetString();
         }
      }

      using var verifier = new InMemoryAsymmetricTokenKeyProvider(clock);

      var encJwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"kid\":\"enc-rsa\",\"alg\":\"RSA-OAEP-256\",\"n\":\"{rsaN}\",\"e\":\"{rsaE}\"}},{{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"enc-ec\",\"alg\":\"ECDH-ES+A256KW\",\"x\":\"{ecX}\",\"y\":\"{ecY}\"}}]}}";
      var encRes = verifier.ImportJwksJson(encJwks.AsSpan());
      await Assert.That(encRes.Failed).IsFalse();
      await Assert.That(encRes.Success).IsEqualTo(0);
      await Assert.That(verifier.GetPublicKeys().Count).IsEqualTo(0);

      var emptyUseJwks = $"{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"\",\"kid\":\"empty-use\",\"x\":\"{edX}\"}}]}}";
      var emptyUseRes = verifier.ImportJwksJson(emptyUseJwks.AsSpan());
      await Assert.That(emptyUseRes.Failed).IsTrue();
      await Assert.That(emptyUseRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var mismatchedEcJwks = $"{{\"keys\":[{{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"kid\":\"bad-ec-alg\",\"alg\":\"ES384\",\"x\":\"{ecX}\",\"y\":\"{ecY}\"}}]}}";
      var mismatchedEcRes = verifier.ImportJwksJson(mismatchedEcJwks.AsSpan());
      await Assert.That(mismatchedEcRes.Failed).IsTrue();
      await Assert.That(mismatchedEcRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var mismatchedOkpJwks = $"{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"bad-ed-alg\",\"alg\":\"RS256\",\"x\":\"{edX}\"}}]}}";
      var mismatchedOkpRes = verifier.ImportJwksJson(mismatchedOkpJwks.AsSpan());
      await Assert.That(mismatchedOkpRes.Failed).IsTrue();
      await Assert.That(mismatchedOkpRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var pinnedPssJwks = $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-1\",\"alg\":\"PS256\",\"n\":\"{rsaN}\",\"e\":\"{rsaE}\"}}]}}";
      var pinnedRes = verifier.ImportJwksJson(pinnedPssJwks.AsSpan());
      await Assert.That(pinnedRes.Failed).IsFalse();
      await Assert.That(pinnedRes.Success).IsEqualTo(1);

      var ps256Token = issuerJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.PS256,
         KeyId = "rsa-1",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success;

      var rs256Token = issuerJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.RS256,
         KeyId = "rsa-1",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success;

      var verifierJwt = new JwtTokenService(asymmetricKeyProvider: verifier, timeProvider: clock);
      var ps256Check = verifierJwt.Validate(ps256Token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.PS256, JwtAlgorithm.RS256]
      });
      await Assert.That(ps256Check.Failed).IsFalse();

      var rs256Check = verifierJwt.Validate(rs256Token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.PS256, JwtAlgorithm.RS256]
      });
      await Assert.That(rs256Check.Failed).IsTrue();
      await Assert.That(rs256Check.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
   }

   [Test]
   public async Task MultiBlockPemWithEcParametersIsRecognizedAsPrivateSigningKey()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var privatePem = ec.ExportECPrivateKeyPem();
      byte[] p256OidDer = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
      var paramsPem = PemEncoding.WriteString("EC PARAMETERS", p256OidDer);
      var multiBlockPem = paramsPem + "\n" + privatePem;

      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock);
      var info = provider.ImportEcdsaPem("ec-multi", multiBlockPem.AsSpan(), makeActive: true);
      await Assert.That(info.IsActive).IsTrue();

      var jwt = new JwtTokenService(asymmetricKeyProvider: provider, timeProvider: clock);
      var issued = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         KeyId = "ec-multi",
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(issued.Failed).IsFalse();

      var jwks = jwt.ExportJwksJson();
      var overwriteRes = provider.ImportJwksJson(jwks.AsSpan());
      await Assert.That(overwriteRes.Failed).IsTrue();
      await Assert.That(overwriteRes.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
   }

   [Test]
   public async Task JwtWithSubSecondLifetimeRemainsValidAtIssuanceUnderZeroClockSkew()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, 800, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "subsec", clock);
      var jwt = new JwtTokenService(symmetricKeyProvider: sym, timeProvider: clock);

      var issued = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "user-1",
         Lifetime = TimeSpan.FromMilliseconds(100)
      });
      await Assert.That(issued.Failed).IsFalse();

      var immediate = jwt.Validate(issued.Success.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.Zero
      });
      await Assert.That(immediate.Failed).IsFalse();

      clock.Advance(TimeSpan.FromMilliseconds(250));

      var afterExpiry = jwt.Validate(issued.Success.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.Zero
      });
      await Assert.That(afterExpiry.Failed).IsTrue();
      await Assert.That(afterExpiry.Error.Code).IsEqualTo(TokenErrorCode.Expired);
   }

   [Test]
   public async Task SymmetricKeyPrefixBoundsAndActionTokenLengthLimitsPreventUnvalidatableTokens()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var oversizedPrefix = new string('k', 120);

      await Assert.That(() => InMemorySymmetricTokenKeyProvider.CreateRandom(32, oversizedPrefix, clock))
         .Throws<ArgumentException>();

      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "ok", clock);
      await Assert.That(() => sym.RotateRandom(32, oversizedPrefix))
         .Throws<ArgumentException>();

      var actionService = new ActionTokenService(
         sym,
         new InMemoryOneTimeTokenConsumptionStore(clock),
         options: new ActionTokenOptions { MaxTokenLength = 128 },
         timeProvider: clock);

      var oversizedAction = actionService.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.PasswordReset,
         SubjectId = "user-1",
         Lifetime = TimeSpan.FromMinutes(10),
         Metadata = [new TokenClaim("note", new string('x', 200))]
      });
      await Assert.That(oversizedAction.Failed).IsTrue();
      await Assert.That(oversizedAction.Error.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);
   }

   [Test]
   public async Task AsymmetricKeyProviderPrunesExpiredJwksKeysOnImportEnforcesCapacityAndSupportsConcurrentVerification()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var issuer = new InMemoryAsymmetricTokenKeyProvider(clock);

      for (var i = 0; i < 16; i++)
      {
         issuer.GenerateKey($"k-{i.ToString(CultureInfo.InvariantCulture)}", AsymmetricKeyAlgorithm.Ed25519, makeActive: i == 15);
      }

      var issuerJwt = new JwtTokenService(asymmetricKeyProvider: issuer, timeProvider: clock);
      var firstBatchJwks = issuerJwt.ExportJwksJson();

      using var verifier = new InMemoryAsymmetricTokenKeyProvider(clock, maxKeys: 16);
      var import1 = verifier.ImportJwksJson(firstBatchJwks.AsSpan(), lifetime: TimeSpan.FromMinutes(5));
      await Assert.That(import1.Failed).IsFalse();
      await Assert.That(import1.Success).IsEqualTo(16);

      using var extraIssuer = new InMemoryAsymmetricTokenKeyProvider(clock);
      extraIssuer.GenerateKey("extra-1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      var extraJwks = new JwtTokenService(asymmetricKeyProvider: extraIssuer, timeProvider: clock).ExportJwksJson();

      var overflowImport = verifier.ImportJwksJson(extraJwks.AsSpan(), lifetime: TimeSpan.FromMinutes(5));
      await Assert.That(overflowImport.Failed).IsTrue();
      await Assert.That(overflowImport.Error.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);

      clock.Advance(TimeSpan.FromMinutes(6));

      var afterPruneImport = verifier.ImportJwksJson(extraJwks.AsSpan(), lifetime: TimeSpan.FromMinutes(5));
      await Assert.That(afterPruneImport.Failed).IsFalse();
      await Assert.That(afterPruneImport.Success).IsEqualTo(1);
      await Assert.That(verifier.GetPublicKeys().Count).IsEqualTo(1);

      var extraJwt = new JwtTokenService(asymmetricKeyProvider: extraIssuer, timeProvider: clock);
      var token = extraJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         KeyId = "extra-1",
         Subject = "concurrent-user",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success;

      var verifierJwt = new JwtTokenService(asymmetricKeyProvider: verifier, timeProvider: clock);
      var tasks = new Task<bool>[8];

      for (var t = 0; t < tasks.Length; t++)
      {
         tasks[t] = Task.Run(() =>
         {
            for (var iter = 0; iter < 25; iter++)
            {
               var res = verifierJwt.Validate(token.AsSpan(), new JwtValidationOptions
               {
                  AllowedAlgorithms = [JwtAlgorithm.EdDSA]
               });

               if (res.Failed)
               {
                  return false;
               }
            }

            return true;
         });
      }

      var results = await Task.WhenAll(tasks);

      for (var i = 0; i < results.Length; i++)
      {
         await Assert.That(results[i]).IsTrue();
      }
   }

   [Test]
   public async Task CrossAlgorithmPemLabelsAreRejectedAndCannotOverwriteActivePrivateSigningKeys()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock);
      provider.GenerateKey("ec-live", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      provider.GenerateKey("rsa-live", AsymmetricKeyAlgorithm.Rsa2048, makeActive: true);

      using var otherEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      var otherEcPubPem = otherEc.ExportSubjectPublicKeyInfoPem();
      var otherEcPrivPem = otherEc.ExportECPrivateKeyPem();

      using var otherRsa = RSA.Create(2048);
      var otherRsaPubPem = otherRsa.ExportSubjectPublicKeyInfoPem();
      var dummyRsaPrivPem = PemEncoding.WriteString("RSA PRIVATE KEY", [1, 2, 3, 4]);
      var dummyRsaPubPem = PemEncoding.WriteString("RSA PUBLIC KEY", [1, 2, 3, 4]);
      var dummyEcPrivPem = PemEncoding.WriteString("EC PRIVATE KEY", [1, 2, 3, 4]);

      var spoofedEcPubWithRsaPriv = dummyRsaPrivPem + "\n" + otherEcPubPem;
      await Assert.That(() => provider.ImportEcdsaPem("ec-live", spoofedEcPubWithRsaPriv.AsSpan(), makeActive: true))
         .Throws<ArgumentException>();

      var spoofedEcPrivWithRsaPub = dummyRsaPubPem + "\n" + otherEcPrivPem;
      await Assert.That(() => provider.ImportEcdsaPem("ec-downgrade", spoofedEcPrivWithRsaPub.AsSpan(), makeActive: true))
         .Throws<ArgumentException>();

      var spoofedRsaPubWithEcPriv = dummyEcPrivPem + "\n" + otherRsaPubPem;
      await Assert.That(() => provider.ImportRsaPem("rsa-live", spoofedRsaPubWithEcPriv.AsSpan(), makeActive: true))
         .Throws<ArgumentException>();

      var conflictingEcPem = otherEcPrivPem + "\n" + otherEcPubPem;
      await Assert.That(() => provider.ImportEcdsaPem("ec-conflict", conflictingEcPem.AsSpan(), makeActive: true))
         .Throws<ArgumentException>();

      var jwt = new JwtTokenService(asymmetricKeyProvider: provider, timeProvider: clock);
      var stillSignsEc = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(stillSignsEc.Failed).IsFalse();

      var stillSignsRsa = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.RS256,
         Subject = "user-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(stillSignsRsa.Failed).IsFalse();

      if (MLDsa.IsSupported)
      {
         using var mldsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
         var mldsaPubPem = mldsa.ExportSubjectPublicKeyInfoPem();
         var spoofedMldsaPem = dummyRsaPrivPem + "\n" + mldsaPubPem;
         await Assert.That(() => provider.ImportMLDsaPem("mldsa-spoof", spoofedMldsaPem.AsSpan(), makeActive: true))
            .Throws<ArgumentException>();
      }
   }

   [Test]
   public async Task UnpinnedAsymmetricIssuanceRetriesWhenSelectedKeyIsRevokedOrExpiredMidRotation()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var inner = new InMemoryAsymmetricTokenKeyProvider(clock);
      inner.GenerateKey("ed-v1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      inner.GenerateKey("p384-v1", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true, lifetime: TimeSpan.FromMinutes(1));

      var wrapper = new RotatingAsymmetricKeyProvider(inner);
      var jwt = new JwtTokenService(asymmetricKeyProvider: wrapper, timeProvider: clock);
      var paseto = new PasetoTokenService(asymmetricKeyProvider: wrapper, timeProvider: clock);

      var rotatedJwt = false;
      wrapper.OnBeforeSign = kid =>
      {
         if (!rotatedJwt && kid == "ed-v1")
         {
            rotatedJwt = true;
            inner.GenerateKey("ed-v2", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
            inner.RevokeKey("ed-v1");
         }
      };

      var jwtRes = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         Subject = "user-rot",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(jwtRes.Failed).IsFalse();

      var jwtVal = jwt.Validate(jwtRes.Success.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.EdDSA]
      });
      await Assert.That(jwtVal.Failed).IsFalse();
      await Assert.That(jwtVal.Success!.VerifiedKeyId).IsEqualTo("ed-v2");

      var rotatedV4 = false;
      wrapper.OnBeforeSign = kid =>
      {
         if (!rotatedV4 && kid == "ed-v2")
         {
            rotatedV4 = true;
            inner.GenerateKey("ed-v3", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
            inner.RevokeKey("ed-v2");
         }
      };

      var v4Res = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Public,
         Subject = "user-rot",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(v4Res.Failed).IsFalse();
      var v4Val = paseto.Validate(v4Res.Success.AsSpan());
      await Assert.That(v4Val.Failed).IsFalse();
      await Assert.That(v4Val.Success!.VerifiedKeyId).IsEqualTo("ed-v3");

      var expiredV3 = false;
      wrapper.OnBeforeSign = kid =>
      {
         if (!expiredV3 && kid == "p384-v1")
         {
            expiredV3 = true;
            clock.Advance(TimeSpan.FromMinutes(2));
            inner.GenerateKey("p384-v2", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);
         }
      };

      var v3Res = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "user-rot",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(v3Res.Failed).IsFalse();
      var v3Val = paseto.Validate(v3Res.Success.AsSpan());
      await Assert.That(v3Val.Failed).IsFalse();
      await Assert.That(v3Val.Success!.VerifiedKeyId).IsEqualTo("p384-v2");
   }

   [Test]
   public async Task SymmetricAndPepperProvidersHonorMakeActiveFalseWhenNoActiveKeyExists()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "sym", clock);
      sym.RevokeKey("sym-v1");
      sym.AddOrRotateKey("legacy-verify-only", RandomNumberGenerator.GetBytes(32), makeActive: false);

      var exportActiveSym = sym.TryExportActiveKey(new byte[32], out _, out _);
      await Assert.That(exportActiveSym.Failed).IsTrue();
      await Assert.That(exportActiveSym.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      var exportLegacySym = sym.TryExportKey("legacy-verify-only".AsSpan(), new byte[32], out var symWritten);
      await Assert.That(exportLegacySym.Failed).IsFalse();
      await Assert.That(symWritten).IsEqualTo(32);

      using var pepper = InMemoryPasswordPepperProvider.CreateRandom(32, "pep_v1");
      pepper.RevokeKey("pep_v1");
      pepper.AddKey("pep_legacy", RandomNumberGenerator.GetBytes(32), makeActive: false);

      var exportActivePep = pepper.TryExportActivePepper(new byte[32], out _, out _);
      await Assert.That(exportActivePep.Failed).IsTrue();
      await Assert.That(exportActivePep.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);

      var exportLegacyPep = pepper.TryExportPepper("pep_legacy".AsSpan(), new byte[32], out var pepWritten);
      await Assert.That(exportLegacyPep.Failed).IsFalse();
      await Assert.That(pepWritten).IsEqualTo(32);
   }

   [Test]
   public async Task JwtAndPasetoRejectWhitespaceOrControlCharacterTokenIdsAndRespectJwksAlgorithmPinning()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var symKey = RandomNumberGenerator.GetBytes(32);
      using var sym = new InMemorySymmetricTokenKeyProvider("k1", symKey, clock);
      var jwt = new JwtTokenService(sym, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);

      var nowUnix = clock.GetUtcNow().ToUnixTimeSeconds();
      var expUnix = clock.GetUtcNow().AddMinutes(10).ToUnixTimeSeconds();
      var headerB64 = Base64Url.EncodeToString(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"kid\":\"k1\"}"));
      var payloadB64 = Base64Url.EncodeToString(Encoding.UTF8.GetBytes($"{{\"sub\":\"u1\",\"jti\":\"\\r\\n\",\"iat\":{nowUnix},\"exp\":{expUnix}}}"));
      var signingInput = Encoding.ASCII.GetBytes($"{headerB64}.{payloadB64}");
      var sig = HMACSHA256.HashData(symKey, signingInput);
      var forgedJwt = $"{headerB64}.{payloadB64}.{Base64Url.EncodeToString(sig)}";

      var jwtVal = jwt.Validate(forgedJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(jwtVal.Failed).IsTrue();
      await Assert.That(jwtVal.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var expIso = clock.GetUtcNow().AddMinutes(10).ToString("O", CultureInfo.InvariantCulture);
      var pasetoPayload = Encoding.UTF8.GetBytes($"{{\"sub\":\"u1\",\"jti\":\"   \",\"exp\":\"{expIso}\"}}");
      var forgedPaseto = PasetoTokenService.EncryptV4LocalRaw(symKey, RandomNumberGenerator.GetBytes(32), pasetoPayload, default, default);

      var pasetoVal = paseto.Validate(forgedPaseto.AsSpan());
      await Assert.That(pasetoVal.Failed).IsTrue();
      await Assert.That(pasetoVal.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      using var issuerAsym = new InMemoryAsymmetricTokenKeyProvider(clock);
      issuerAsym.GenerateKey("ed-oidc", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      issuerAsym.GenerateKey("p384-oidc", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);

      var issuerJwt = new JwtTokenService(asymmetricKeyProvider: issuerAsym, timeProvider: clock);
      var issuerPaseto = new PasetoTokenService(asymmetricKeyProvider: issuerAsym, timeProvider: clock);
      var jwks = issuerJwt.ExportJwksJson();

      using var verifierAsym = new InMemoryAsymmetricTokenKeyProvider(clock);
      verifierAsym.ImportJwksJson(jwks);
      var verifierPaseto = new PasetoTokenService(asymmetricKeyProvider: verifierAsym, timeProvider: clock);

      var v4Tok = issuerPaseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Public,
         Subject = "u1",
         KeyId = "ed-oidc",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var v3Tok = issuerPaseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "u1",
         KeyId = "p384-oidc",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var v4Val = verifierPaseto.Validate(v4Tok.AsSpan());
      var v3Val = verifierPaseto.Validate(v3Tok.AsSpan());

      await Assert.That(v4Val.Failed).IsTrue();
      await Assert.That(v4Val.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
      await Assert.That(v3Val.Failed).IsTrue();
      await Assert.That(v3Val.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
   }

   [Test]
   public async Task AddBeskarTokensSnapshotsCallerTemplatesEagerlyAndHonorsCustomRevocationSkewGrace()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var services = new ServiceCollection();
      services.AddSingleton<TimeProvider>(clock);

      using (var symTemplate = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "snap", clock))
      using (var pepperTemplate = InMemoryPasswordPepperProvider.CreateRandom(32, "pep"))
      {
         services.AddBeskarTokens(
            symmetricKeyTemplate: symTemplate,
            passwordPepperTemplate: pepperTemplate,
            passwordHasherOptions: PasswordHasherOptions.Testing,
            revocationClockSkewGrace: TimeSpan.FromMinutes(2));
      }

      await using var provider = services.BuildServiceProvider();
      var jwt = provider.GetRequiredService<IJwtTokenService>();
      var revocations = provider.GetRequiredService<ITokenRevocationProvider>();
      var hasher = provider.GetRequiredService<IPasswordHasher>();

      var token = jwt.Issue(new JwtIssueRequest
      {
         Subject = "user-snap",
         TokenId = "snap-jti-1",
         Lifetime = TimeSpan.FromMinutes(1)
      }).Success!;

      revocations.Revoke("snap-jti-1", clock.GetUtcNow().AddMinutes(1));
      clock.Advance(TimeSpan.FromSeconds(100));

      var validated = jwt.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.FromMinutes(2)
      });

      var hash = hasher.HashPassword("S3cur3!Pass".AsSpan()).Success!;
      var verified = hasher.VerifyPassword("S3cur3!Pass".AsSpan(), hash.AsSpan());

      await Assert.That(validated.Failed).IsTrue();
      await Assert.That(validated.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That(verified.IsValid).IsTrue();
   }

   [Test]
   public async Task CustomClaimsPreserveUlongAndDecimalPrecisionAndRfc3339TruncatesSubTickDigitsWithoutRounding()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      var symKey = RandomNumberGenerator.GetBytes(32);
      using var sym = new InMemorySymmetricTokenKeyProvider("prec", symKey, clock);
      var auditSink = new CapturingTokenAuditSink();
      var jwt = new JwtTokenService(sym, auditSink: auditSink, timeProvider: clock);
      var paseto = new PasetoTokenService(sym, auditSink: auditSink, timeProvider: clock);

      var t1 = jwt.Issue(new JwtIssueRequest
      {
         Subject = "u1",
         Lifetime = TimeSpan.FromMinutes(10),
         CustomClaims =
         [
            new TokenClaim("account_id", "9223372036854775808", TokenClaimValueKind.Number),
            new TokenClaim("amount", "12345678901234567.89", TokenClaimValueKind.Number)
         ]
      }).Success!;

      var t2 = jwt.Issue(new JwtIssueRequest
      {
         Subject = "u1",
         Lifetime = TimeSpan.FromMinutes(10),
         CustomClaims =
         [
            new TokenClaim("account_id", "9223372036854775809", TokenClaimValueKind.Number)
         ]
      }).Success!;

      var v1 = jwt.Validate(t1.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }).Success!;
      var v2 = jwt.Validate(t2.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }).Success!;

      await Assert.That(v1.CustomClaims.Single(static c => c.Name == "account_id").Value).IsEqualTo("9223372036854775808");
      await Assert.That(v2.CustomClaims.Single(static c => c.Name == "account_id").Value).IsEqualTo("9223372036854775809");
      await Assert.That(v1.CustomClaims.Single(static c => c.Name == "amount").Value).IsEqualTo("12345678901234567.89");

      var expTruncPayload = Encoding.UTF8.GetBytes("{\"sub\":\"u1\",\"exp\":\"2026-12-26T12:00:00.99999995Z\"}");
      var expTruncToken = PasetoTokenService.EncryptV4LocalRaw(symKey, RandomNumberGenerator.GetBytes(32), expTruncPayload, default, default);
      var expTruncVal = paseto.Validate(expTruncToken.AsSpan(), new PasetoValidationOptions { ClockSkew = TimeSpan.Zero });
      await Assert.That(expTruncVal.Failed).IsFalse();
      await Assert.That(expTruncVal.Success!.ExpiresAtUtc).IsEqualTo(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero).AddTicks(9_999_999));

      var highOffsetPayload = Encoding.UTF8.GetBytes("{\"sub\":\"u1\",\"exp\":\"9999-12-31T23:59:59.99999999+05:00\"}");
      var highOffsetToken = PasetoTokenService.EncryptV4LocalRaw(symKey, RandomNumberGenerator.GetBytes(32), highOffsetPayload, default, default);
      var highOffsetVal = paseto.Validate(highOffsetToken.AsSpan());
      await Assert.That(highOffsetVal.Failed).IsFalse();
      await Assert.That(highOffsetVal.Success!.ExpiresAtUtc).IsEqualTo(new DateTimeOffset(9999, 12, 31, 18, 59, 59, TimeSpan.Zero).AddTicks(9_999_999));

      var badJwtType = jwt.Issue(new JwtIssueRequest { Subject = "u1", Type = new string('x', 129), Lifetime = TimeSpan.FromMinutes(5) });
      await Assert.That(badJwtType.Failed).IsTrue();
      await Assert.That(badJwtType.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var actionSvc = new ActionTokenService(sym, new InMemoryOneTimeTokenConsumptionStore(clock), timeProvider: clock);
      var badActionId = actionSvc.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.EmailVerification,
         SubjectId = "u1",
         TokenId = "bad\r\nid",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(badActionId.Failed).IsTrue();
      await Assert.That(badActionId.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var badV3Split = paseto.Validate("v3.public.".AsSpan());
      await Assert.That(badV3Split.Failed).IsTrue();
      await Assert.That(auditSink.Snapshot().Last().Format).IsEqualTo(TokenFormat.PasetoV3Public);

      using var writer = new ZeroingPooledBufferWriter(64);
      writer.GetSpan(16);
      writer.Advance(8);
      await Assert.That(() => writer.Advance(int.MaxValue)).Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task AsymmetricKeyProviderBoundsKeylessFallbackWhenCompatibleKeysExceedLimit()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock, maxKeys: 64, maxKeylessFallbackKeys: 2);
      var jwt = new JwtTokenService(asymmetricKeyProvider: asym, timeProvider: clock);
      var paseto = new PasetoTokenService(asymmetricKeyProvider: asym, timeProvider: clock);

      asym.GenerateKey("ed-1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      asym.GenerateKey("ed-2", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      asym.GenerateKey("p384-1", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);
      asym.GenerateKey("p384-2", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);

      var nowUnix = clock.GetUtcNow().ToUnixTimeSeconds();
      var expUnix = clock.GetUtcNow().AddMinutes(5).ToUnixTimeSeconds();
      var keylessHeader = Base64Url.EncodeToString("{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}"u8);
      var keylessPayload = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(string.Create(
         CultureInfo.InvariantCulture,
         $"{{\"sub\":\"user-keyless\",\"iat\":{nowUnix},\"exp\":{expUnix}}}")));
      var keylessInput = Encoding.ASCII.GetBytes($"{keylessHeader}.{keylessPayload}");
      var keylessSig = new byte[64];
      var signKeylessRes = asym.TrySignJwt(JwtAlgorithm.EdDSA, keylessInput, keylessSig, out var keylessSigLen, "ed-1");

      if (!signKeylessRes.HasValue)
      {
         throw new InvalidOperationException("Failed to sign keyless EdDSA JWT.");
      }

      var keylessJwt = $"{keylessHeader}.{keylessPayload}.{Base64Url.EncodeToString(keylessSig.AsSpan(0, keylessSigLen))}";

      var keyedJwtRes = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         Subject = "user-keyed",
         KeyId = "ed-1",
         Lifetime = TimeSpan.FromMinutes(5)
      });

      var keylessV4Res = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Public,
         Subject = "user-v4",
         KeyId = "ed-1",
         EmbedKeyIdInFooter = false,
         Lifetime = TimeSpan.FromMinutes(5)
      });

      var keylessV3Res = paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "user-v3",
         KeyId = "p384-1",
         EmbedKeyIdInFooter = false,
         Lifetime = TimeSpan.FromMinutes(5)
      });

      if (!keyedJwtRes.HasValue
         || !keylessV4Res.HasValue
         || !keylessV3Res.HasValue)
      {
         throw new InvalidOperationException("Failed to issue asymmetric test tokens.");
      }

      await Assert.That(jwt.Validate(keylessJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.EdDSA] }).HasValue).IsTrue();
      await Assert.That(paseto.Validate(keylessV4Res.Success.AsSpan()).HasValue).IsTrue();
      await Assert.That(paseto.Validate(keylessV3Res.Success.AsSpan()).HasValue).IsTrue();

      asym.GenerateKey("ed-3", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      asym.GenerateKey("p384-3", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);

      var exceededJwt = jwt.Validate(keylessJwt.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.EdDSA] });
      var exceededV4 = paseto.Validate(keylessV4Res.Success.AsSpan());
      var exceededV3 = paseto.Validate(keylessV3Res.Success.AsSpan());
      var keyedStillValid = jwt.Validate(keyedJwtRes.Success.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.EdDSA] });

      await Assert.That(exceededJwt.Failed).IsTrue();
      await Assert.That(exceededJwt.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);
      await Assert.That(exceededV4.Failed).IsTrue();
      await Assert.That(exceededV4.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);
      await Assert.That(exceededV3.Failed).IsTrue();
      await Assert.That(exceededV3.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);
      await Assert.That(keyedStillValid.HasValue).IsTrue();

      using var disabledKeyless = new InMemoryAsymmetricTokenKeyProvider(clock, maxKeylessFallbackKeys: 0);
      disabledKeyless.GenerateKey("only-ed", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      var strictJwt = new JwtTokenService(asymmetricKeyProvider: disabledKeyless, timeProvider: clock);
      var strictSig = new byte[64];
      var strictSignRes = disabledKeyless.TrySignJwt(JwtAlgorithm.EdDSA, keylessInput, strictSig, out var strictSigLen, "only-ed");

      if (!strictSignRes.HasValue)
      {
         throw new InvalidOperationException("Failed to sign single keyless test token.");
      }

      var singleKeyless = $"{keylessHeader}.{keylessPayload}.{Base64Url.EncodeToString(strictSig.AsSpan(0, strictSigLen))}";
      var strictVal = strictJwt.Validate(singleKeyless.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.EdDSA] });
      await Assert.That(strictVal.Failed).IsTrue();
      await Assert.That(strictVal.Error.Code).IsEqualTo(TokenErrorCode.KeyNotFound);
   }
}
