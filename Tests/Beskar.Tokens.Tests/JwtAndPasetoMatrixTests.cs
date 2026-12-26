using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class JwtAndPasetoMatrixTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
   private static readonly InMemorySymmetricTokenKeyProvider SharedSymmetric64 = CreateSharedSymmetric64();
   private static readonly InMemorySymmetricTokenKeyProvider SharedSymmetric32 = CreateSharedSymmetric32();
   private static readonly InMemoryAsymmetricTokenKeyProvider SharedAsymmetric = CreateSharedAsymmetric();

   [Test]
   [Arguments(JwtAlgorithm.HS256, "sym64")]
   [Arguments(JwtAlgorithm.HS384, "sym64")]
   [Arguments(JwtAlgorithm.HS512, "sym64")]
   [Arguments(JwtAlgorithm.ES256, "ec256")]
   [Arguments(JwtAlgorithm.ES384, "ec384")]
   [Arguments(JwtAlgorithm.ES512, "ec521")]
   [Arguments(JwtAlgorithm.RS256, "rsa2048")]
   [Arguments(JwtAlgorithm.RS384, "rsa2048")]
   [Arguments(JwtAlgorithm.RS512, "rsa2048")]
   [Arguments(JwtAlgorithm.PS256, "rsa2048")]
   [Arguments(JwtAlgorithm.PS384, "rsa2048")]
   [Arguments(JwtAlgorithm.PS512, "rsa2048")]
   [Arguments(JwtAlgorithm.EdDSA, "ed25519")]
   [Arguments(JwtAlgorithm.MLDsa44, "mldsa44")]
   [Arguments(JwtAlgorithm.MLDsa65, "mldsa65")]
   [Arguments(JwtAlgorithm.MLDsa87, "mldsa87")]
   public async Task JwtIssueValidateAndTamperDetectionWorkForEveryAlgorithm(JwtAlgorithm algorithm, string keyId)
   {
      if (algorithm is JwtAlgorithm.MLDsa44 or JwtAlgorithm.MLDsa65 or JwtAlgorithm.MLDsa87 && !MLDsa.IsSupported)
      {
         return;
      }

      var clock = new DeterministicTestClock(BaseTime);
      var service = new JwtTokenService(SharedSymmetric64, SharedAsymmetric, timeProvider: clock);

      var issued = service.Issue(new JwtIssueRequest
      {
         Algorithm = algorithm,
         KeyId = keyId,
         Type = "at+jwt",
         Subject = "user:matrix",
         Issuer = "https://issuer.beskar.test",
         Audiences = ["api-a", "api-b"],
         TenantId = "tenant-1",
         Lifetime = TimeSpan.FromMinutes(20),
         Scopes = ["orders:read", "orders:write"],
         Roles = ["Operator"],
         AuthMethods = ["pwd", "mfa"],
         AuthTimeUtc = BaseTime.AddMinutes(-2),
         PermissionMask = "m1.Aw"
      });

      await Assert.That(issued.Failed).IsFalse();

      var validationOptions = new JwtValidationOptions
      {
         AllowedAlgorithms = [algorithm],
         ExpectedIssuer = "https://issuer.beskar.test",
         ExpectedAudience = "api-b",
         RequiredType = "at+jwt",
         ExpectedSubject = "user:matrix",
         RequiredScopes = ["orders:read", "orders:write"],
         RequireTokenId = true,
         ClockSkew = TimeSpan.Zero
      };

      var issuedToken = issued.Success!;
      var validated = service.Validate(issuedToken.AsSpan(), validationOptions);

      await Assert.That(validated.Failed).IsFalse();
      await Assert.That(validated.Success!.Header.Algorithm).IsEqualTo(algorithm);
      await Assert.That(validated.Success.Header.KeyId).IsEqualTo(keyId);
      await Assert.That(validated.Success.Header.Type).IsEqualTo("at+jwt");
      await Assert.That(validated.Success.Subject).IsEqualTo("user:matrix");
      await Assert.That(validated.Success.TenantId).IsEqualTo("tenant-1");
      await Assert.That(validated.Success.PermissionMask).IsEqualTo("m1.Aw");
      await Assert.That(validated.Success.Roles).Contains("Operator");
      await Assert.That(validated.Success.AuthMethods).Contains("mfa");

      var wrongAlg = algorithm == JwtAlgorithm.HS256 ? JwtAlgorithm.HS384 : JwtAlgorithm.HS256;
      var disallowed = service.Validate(issuedToken.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [wrongAlg],
         ClockSkew = TimeSpan.Zero
      });

      await Assert.That(disallowed.Failed).IsTrue();
      await Assert.That(disallowed.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);

      var tamperedSig = FlipCharacterInSegment(issuedToken, segmentIndex: 2);
      var tamperedSigRes = service.Validate(tamperedSig.AsSpan(), validationOptions);
      await Assert.That(tamperedSigRes.Failed).IsTrue();
      await Assert.That(tamperedSigRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var tamperedPayload = FlipCharacterInSegment(issuedToken, segmentIndex: 1);
      var tamperedPayloadRes = service.Validate(tamperedPayload.AsSpan(), validationOptions);
      await Assert.That(tamperedPayloadRes.Failed).IsTrue();
   }

   [Test]
   [Arguments("", TokenErrorCode.MalformedToken)]
   [Arguments("not-a-jwt", TokenErrorCode.MalformedToken)]
   [Arguments("a.b", TokenErrorCode.MalformedToken)]
   [Arguments("a.b.c.d", TokenErrorCode.MalformedToken)]
   [Arguments("..c", TokenErrorCode.MalformedToken)]
   [Arguments("a..c", TokenErrorCode.MalformedToken)]
   [Arguments("a.b.", TokenErrorCode.MalformedToken)]
   [Arguments("a.b.c ", TokenErrorCode.InvalidHeader)]
   [Arguments("a.b.c\n", TokenErrorCode.InvalidHeader)]
   [Arguments("!!!!.bbbb.cccc", TokenErrorCode.InvalidHeader)]
   [Arguments("e30.e30.AAAA", TokenErrorCode.InvalidHeader)]
   [Arguments("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.AAAA", TokenErrorCode.UnsupportedAlgorithm)]
   [Arguments("eyJhbGciOiJOT05FIn0.eyJzdWIiOiJ1MSJ9.AAAA", TokenErrorCode.UnsupportedAlgorithm)]
   [Arguments("eyJhbGciOiJIUzI1NiIsImNyaXQiOlsidW5rbm93biJdfQ.eyJzdWIiOiJ1MSJ9.AAAA", TokenErrorCode.InvalidHeader)]
   [Arguments("eyJhbGciOiJIUzI1NiIsImtpZCI6ImsiLCJraWQiOiJrMiJ9.eyJzdWIiOiJ1MSJ9.AAAA", TokenErrorCode.InvalidHeader)]
   public async Task JwtValidateRejectsMalformedHeadersAndDisallowedAlgorithms(string rawToken, TokenErrorCode expectedCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new JwtTokenService(SharedSymmetric64, SharedAsymmetric, timeProvider: clock);
      var res = service.Validate(rawToken.AsSpan());

      await Assert.That(res.Failed).IsTrue();
      await Assert.That(res.Error.Code).IsEqualTo(expectedCode);
   }

   [Test]
   [Arguments("https://wrong.test", "api", "JWT", "u1", "read", TokenErrorCode.IssuerMismatch)]
   [Arguments("https://iss.test", "wrong-aud", "JWT", "u1", "read", TokenErrorCode.AudienceMismatch)]
   [Arguments("https://iss.test", "api", "at+jwt", "u1", "read", TokenErrorCode.InvalidHeader)]
   [Arguments("https://iss.test", "api", "JWT", "u2", "read", TokenErrorCode.SubjectMismatch)]
   [Arguments("https://iss.test", "api", "JWT", "u1", "admin", TokenErrorCode.ScopeInsufficient)]
   public async Task JwtValidateEnforcesAllPolicyMismatchChecks(
      string expectedIssuer,
      string expectedAudience,
      string requiredType,
      string expectedSubject,
      string requiredScope,
      TokenErrorCode expectedError)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new JwtTokenService(SharedSymmetric64, timeProvider: clock);

      var token = service.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym64",
         Subject = "u1",
         Issuer = "https://iss.test",
         Audiences = ["api"],
         Scopes = ["read"],
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var res = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ExpectedIssuer = expectedIssuer,
         ExpectedAudience = expectedAudience,
         RequiredType = requiredType,
         ExpectedSubject = expectedSubject,
         RequiredScopes = [requiredScope],
         ClockSkew = TimeSpan.Zero
      });

      await Assert.That(res.Failed).IsTrue();
      await Assert.That(res.Error.Code).IsEqualTo(expectedError);
   }

   [Test]
   [Arguments(0, 0, false)]
   [Arguments(599, 0, false)]
   [Arguments(600, 0, true)]
   [Arguments(610, 15, false)]
   [Arguments(615, 15, true)]
   public async Task JwtValidateEnforcesExactExpirationAndClockSkewBoundaries(int elapsedSeconds, int skewSeconds, bool shouldExpire)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new JwtTokenService(SharedSymmetric64, timeProvider: clock);

      var token = service.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym64",
         Subject = "u1",
         Lifetime = TimeSpan.FromSeconds(600)
      }).Success!;

      clock.Advance(TimeSpan.FromSeconds(elapsedSeconds));

      var res = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.FromSeconds(skewSeconds)
      });

      await Assert.That(res.Failed).IsEqualTo(shouldExpire);

      if (shouldExpire)
      {
         await Assert.That(res.Error.Code).IsEqualTo(TokenErrorCode.Expired);
      }
   }

   [Test]
   [Arguments(0, 0, true)]
   [Arguments(59, 0, true)]
   [Arguments(60, 0, false)]
   [Arguments(50, 10, false)]
   [Arguments(49, 10, true)]
   public async Task JwtValidateEnforcesNotBeforeBoundaries(int elapsedSeconds, int skewSeconds, bool shouldBeNotYetValid)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new JwtTokenService(SharedSymmetric64, timeProvider: clock);

      var token = service.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym64",
         Subject = "u1",
         NotBeforeUtc = BaseTime.AddSeconds(60),
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      clock.Advance(TimeSpan.FromSeconds(elapsedSeconds));

      var res = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.FromSeconds(skewSeconds)
      });

      await Assert.That(res.Failed).IsEqualTo(shouldBeNotYetValid);

      if (shouldBeNotYetValid)
      {
         await Assert.That(res.Error.Code).IsEqualTo(TokenErrorCode.NotYetValid);
      }
   }

   [Test]
   [Arguments("strClaim", "hello world", TokenClaimValueKind.String)]
   [Arguments("escapedClaim", "a\"b\\c\nd", TokenClaimValueKind.String)]
   [Arguments("intClaim", "42", TokenClaimValueKind.Number)]
   [Arguments("negClaim", "-99.5", TokenClaimValueKind.Number)]
   [Arguments("trueClaim", "true", TokenClaimValueKind.Boolean)]
   [Arguments("falseClaim", "false", TokenClaimValueKind.Boolean)]
   public async Task JwtPreservesCustomClaimKindsAndValues(string name, string value, TokenClaimValueKind kind)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new JwtTokenService(SharedSymmetric64, timeProvider: clock);

      var token = service.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym64",
         Subject = "u1",
         Lifetime = TimeSpan.FromMinutes(5),
         CustomClaims = [new TokenClaim(name, value, kind)]
      }).Success!;

      var res = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ClockSkew = TimeSpan.Zero
      });

      await Assert.That(res.Failed).IsFalse();
      await Assert.That(res.Success!.CustomClaims.Length).IsEqualTo(1);
      await Assert.That(res.Success.CustomClaims[0].Name).IsEqualTo(name);
      await Assert.That(res.Success.CustomClaims[0].Kind).IsEqualTo(kind);
      await Assert.That(res.Success.CustomClaims[0].Value).IsEqualTo(value);
   }

   [Test]
   public async Task JwtEnforcesMinIssuedAtMaxTokenLengthAndRevocation()
   {
      var clock = new DeterministicTestClock(BaseTime);
      var revocations = new InMemoryTokenRevocationProvider(clock);
      var service = new JwtTokenService(SharedSymmetric64, revocationProvider: revocations, timeProvider: clock);

      var token = service.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         KeyId = "sym64",
         Subject = "u1",
         TokenId = "jti-001",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var tooLongRes = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         MaxTokenLength = token.Length - 1
      });
      await Assert.That(tooLongRes.Error.Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);

      var minIatRes = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         MinIssuedAtUtc = BaseTime.AddSeconds(1),
         ClockSkew = TimeSpan.Zero
      });
      await Assert.That(minIatRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidIssuedAt);

      revocations.Revoke("jti-001", BaseTime.AddMinutes(10));
      var revokedRes = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         CheckRevocation = true
      });
      await Assert.That(revokedRes.Error.Code).IsEqualTo(TokenErrorCode.Revoked);

      var skipRevokeRes = service.Validate(token.AsSpan(), new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         CheckRevocation = false
      });
      await Assert.That(skipRevokeRes.Failed).IsFalse();
   }

   [Test]
   [Arguments(PasetoVersion.V3, PasetoPurpose.Local, "sym32", true)]
   [Arguments(PasetoVersion.V3, PasetoPurpose.Local, "sym32", false)]
   [Arguments(PasetoVersion.V3, PasetoPurpose.Public, "ec384", true)]
   [Arguments(PasetoVersion.V3, PasetoPurpose.Public, "ec384", false)]
   [Arguments(PasetoVersion.V4, PasetoPurpose.Local, "sym32", true)]
   [Arguments(PasetoVersion.V4, PasetoPurpose.Local, "sym32", false)]
   [Arguments(PasetoVersion.V4, PasetoPurpose.Public, "ed25519", true)]
   [Arguments(PasetoVersion.V4, PasetoPurpose.Public, "ed25519", false)]
   public async Task PasetoIssueValidateImplicitAssertionAndTamperMatrixSucceeds(
      PasetoVersion version,
      PasetoPurpose purpose,
      string keyId,
      bool embedFooter)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new PasetoTokenService(SharedSymmetric32, SharedAsymmetric, timeProvider: clock);
      var assertion = Encoding.UTF8.GetBytes("tenant:acme|channel:api");

      var issued = service.Issue(new PasetoIssueRequest
      {
         Version = version,
         Purpose = purpose,
         KeyId = keyId,
         Subject = "user:paseto",
         Issuer = "https://paseto.beskar.test",
         Audience = "orders-service",
         TenantId = "acme",
         Lifetime = TimeSpan.FromMinutes(15),
         Scopes = ["orders:read", "orders:write"],
         Roles = ["Maintainer"],
         AuthMethods = ["pwd", "mfa"],
         AuthTimeUtc = BaseTime.AddMinutes(-1),
         PermissionMask = "m1.BQ",
         ImplicitAssertion = assertion,
         EmbedKeyIdInFooter = embedFooter,
         CustomClaims = [new TokenClaim("tier", "gold", TokenClaimValueKind.String)]
      });

      await Assert.That(issued.Failed).IsFalse();

      var opts = new PasetoValidationOptions
      {
         AllowedVersions = [version],
         AllowedPurposes = [purpose],
         ExpectedIssuer = "https://paseto.beskar.test",
         ExpectedAudience = "orders-service",
         ExpectedSubject = "user:paseto",
         RequiredScopes = ["orders:read"],
         ImplicitAssertion = assertion,
         RequireTokenId = true,
         ClockSkew = TimeSpan.Zero
      };

      var issuedToken = issued.Success!;
      var validated = service.Validate(issuedToken.AsSpan(), opts);

      await Assert.That(validated.Failed).IsFalse();
      await Assert.That(validated.Success!.Version).IsEqualTo(version);
      await Assert.That(validated.Success.Purpose).IsEqualTo(purpose);
      await Assert.That(validated.Success.Subject).IsEqualTo("user:paseto");
      await Assert.That(validated.Success.TenantId).IsEqualTo("acme");
      await Assert.That(validated.Success.PermissionMask).IsEqualTo("m1.BQ");
      await Assert.That(validated.Success.VerifiedKeyId).IsEqualTo(keyId);
      await Assert.That(validated.Success.Footer is not null).IsEqualTo(embedFooter);

      var wrongAssertion = service.Validate(issuedToken.AsSpan(), new PasetoValidationOptions
      {
         AllowedVersions = [version],
         AllowedPurposes = [purpose],
         ImplicitAssertion = Encoding.UTF8.GetBytes("tenant:evil"),
         ClockSkew = TimeSpan.Zero
      });
      await Assert.That(wrongAssertion.Failed).IsTrue();
      await Assert.That(wrongAssertion.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      var otherVersion = version == PasetoVersion.V4 ? PasetoVersion.V3 : PasetoVersion.V4;
      var wrongVersionRes = service.Validate(issuedToken.AsSpan(), new PasetoValidationOptions
      {
         AllowedVersions = [otherVersion],
         AllowedPurposes = [purpose],
         ImplicitAssertion = assertion
      });
      await Assert.That(wrongVersionRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedVersion);

      var otherPurpose = purpose == PasetoPurpose.Local ? PasetoPurpose.Public : PasetoPurpose.Local;
      var wrongPurposeRes = service.Validate(issuedToken.AsSpan(), new PasetoValidationOptions
      {
         AllowedVersions = [version],
         AllowedPurposes = [otherPurpose],
         ImplicitAssertion = assertion
      });
      await Assert.That(wrongPurposeRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedVersion);

      var tamperedPayload = FlipCharacterInSegment(issuedToken, segmentIndex: 2);
      var tamperedRes = service.Validate(tamperedPayload.AsSpan(), opts);
      await Assert.That(tamperedRes.Failed).IsTrue();
   }

   [Test]
   [Arguments("", TokenErrorCode.MalformedToken)]
   [Arguments("v4.local", TokenErrorCode.UnsupportedVersion)]
   [Arguments("v1.local.AAAA", TokenErrorCode.UnsupportedVersion)]
   [Arguments("v2.public.AAAA", TokenErrorCode.UnsupportedVersion)]
   [Arguments("v4.unknown.AAAA", TokenErrorCode.UnsupportedVersion)]
   [Arguments("v4.local.", TokenErrorCode.MalformedToken)]
   [Arguments("v4.local.AAAA.BBBB.CCCC", TokenErrorCode.MalformedToken)]
   [Arguments("v4.local.!!!!", TokenErrorCode.MalformedToken)]
   [Arguments("v4.public.AAAA", TokenErrorCode.MalformedToken)]
   [Arguments("v3.local.AAAA", TokenErrorCode.MalformedToken)]
   [Arguments("v3.public.AAAA", TokenErrorCode.MalformedToken)]
   [Arguments("v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.!!!!", TokenErrorCode.InvalidFooter)]
   public async Task PasetoValidateRejectsMalformedTokensAndUnsupportedHeaders(string rawToken, TokenErrorCode expectedCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new PasetoTokenService(SharedSymmetric32, SharedAsymmetric, timeProvider: clock);
      var res = service.Validate(rawToken.AsSpan());

      await Assert.That(res.Failed).IsTrue();
      await Assert.That(res.Error.Code).IsEqualTo(expectedCode);
   }

   [Test]
   [Arguments("https://wrong.test", "aud", "u1", "read", TokenErrorCode.IssuerMismatch)]
   [Arguments("https://iss.test", "wrong", "u1", "read", TokenErrorCode.AudienceMismatch)]
   [Arguments("https://iss.test", "aud", "u2", "read", TokenErrorCode.SubjectMismatch)]
   [Arguments("https://iss.test", "aud", "u1", "write", TokenErrorCode.ScopeInsufficient)]
   public async Task PasetoValidateEnforcesPolicyMismatches(
      string expectedIssuer,
      string expectedAudience,
      string expectedSubject,
      string requiredScope,
      TokenErrorCode expectedCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var service = new PasetoTokenService(SharedSymmetric32, timeProvider: clock);

      var token = service.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         KeyId = "sym32",
         Subject = "u1",
         Issuer = "https://iss.test",
         Audience = "aud",
         Scopes = ["read"],
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      var res = service.Validate(token.AsSpan(), new PasetoValidationOptions
      {
         ExpectedIssuer = expectedIssuer,
         ExpectedAudience = expectedAudience,
         ExpectedSubject = expectedSubject,
         RequiredScopes = [requiredScope],
         ClockSkew = TimeSpan.Zero
      });

      await Assert.That(res.Failed).IsTrue();
      await Assert.That(res.Error.Code).IsEqualTo(expectedCode);
   }

   [Test]
   [Arguments(0, false, TokenErrorCode.None)]
   [Arguments(599, false, TokenErrorCode.None)]
   [Arguments(600, true, TokenErrorCode.Expired)]
   public async Task PasetoValidateEnforcesExpirationAndRevocationAndMinIssuedAt(
      int elapsedSeconds,
      bool shouldFail,
      TokenErrorCode expectedCode)
   {
      var clock = new DeterministicTestClock(BaseTime);
      var revocations = new InMemoryTokenRevocationProvider(clock);
      var service = new PasetoTokenService(SharedSymmetric32, revocationProvider: revocations, timeProvider: clock);

      var token = service.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         KeyId = "sym32",
         Subject = "u1",
         TokenId = "p-jti-1",
         Lifetime = TimeSpan.FromSeconds(600)
      }).Success!;

      clock.Advance(TimeSpan.FromSeconds(elapsedSeconds));

      var res = service.Validate(token.AsSpan(), new PasetoValidationOptions { ClockSkew = TimeSpan.Zero });
      await Assert.That(res.Failed).IsEqualTo(shouldFail);

      if (shouldFail)
      {
         await Assert.That(res.Error.Code).IsEqualTo(expectedCode);
      }
      else
      {
         revocations.Revoke("p-jti-1", BaseTime.AddHours(1));
         var revoked = service.Validate(token.AsSpan(), new PasetoValidationOptions { ClockSkew = TimeSpan.Zero });
         await Assert.That(revoked.Error.Code).IsEqualTo(TokenErrorCode.Revoked);
      }
   }

   [Test]
   [Arguments(TokenErrorCode.MalformedToken)]
   [Arguments(TokenErrorCode.InvalidSignature)]
   [Arguments(TokenErrorCode.Expired)]
   [Arguments(TokenErrorCode.Revoked)]
   [Arguments(TokenErrorCode.KeyNotFound)]
   [Arguments(TokenErrorCode.KeyRevoked)]
   [Arguments(TokenErrorCode.KeyExpired)]
   [Arguments(TokenErrorCode.PayloadTooLarge)]
   [Arguments(TokenErrorCode.InvalidArgument)]
   [Arguments(TokenErrorCode.Disposed)]
   public async Task TokenErrorFactoriesAndFastEnumConversionsAreConsistent(TokenErrorCode code)
   {
      var err = TokenError.Create(code, "test-msg");
      var fastName = code.ToFastString();

      await Assert.That(err.Code).IsEqualTo(code);
      await Assert.That(err.Message).IsEqualTo("test-msg");
      await Assert.That(string.IsNullOrEmpty(fastName)).IsFalse();
      await Assert.That(fastName).IsEqualTo(code.ToString());
   }

   [Test]
   public async Task TokenErrorNamedHelpersReturnExpectedCodes()
   {
      await Assert.That(TokenError.Malformed("m").Code).IsEqualTo(TokenErrorCode.MalformedToken);
      await Assert.That(TokenError.InvalidSignature().Code).IsEqualTo(TokenErrorCode.InvalidSignature);
      await Assert.That(TokenError.Expired().Code).IsEqualTo(TokenErrorCode.Expired);
      await Assert.That(TokenError.Revoked().Code).IsEqualTo(TokenErrorCode.Revoked);
      await Assert.That(TokenError.KeyNotFound("k1").Code).IsEqualTo(TokenErrorCode.KeyNotFound);
      await Assert.That(TokenError.KeyRevoked("k1").Code).IsEqualTo(TokenErrorCode.KeyRevoked);
      await Assert.That(TokenError.PayloadTooLarge("big").Code).IsEqualTo(TokenErrorCode.PayloadTooLarge);
      await Assert.That(TokenError.InvalidArgument("bad").Code).IsEqualTo(TokenErrorCode.InvalidArgument);
   }

   private static InMemorySymmetricTokenKeyProvider CreateSharedSymmetric64()
   {
      var provider = new InMemorySymmetricTokenKeyProvider(new DeterministicTestClock(BaseTime));
      var keyBytes = new byte[64];

      for (var i = 0; i < keyBytes.Length; i++)
      {
         keyBytes[i] = (byte)((i * 29 + 7) & 0xFF);
      }

      provider.AddOrRotateKey("sym64", keyBytes, makeActive: true);
      return provider;
   }

   private static InMemorySymmetricTokenKeyProvider CreateSharedSymmetric32()
   {
      var provider = new InMemorySymmetricTokenKeyProvider(new DeterministicTestClock(BaseTime));
      var keyBytes = new byte[32];

      for (var i = 0; i < keyBytes.Length; i++)
      {
         keyBytes[i] = (byte)((i * 31 + 11) & 0xFF);
      }

      provider.AddOrRotateKey("sym32", keyBytes, makeActive: true);
      return provider;
   }

   private static InMemoryAsymmetricTokenKeyProvider CreateSharedAsymmetric()
   {
      var provider = new InMemoryAsymmetricTokenKeyProvider(new DeterministicTestClock(BaseTime));
      provider.GenerateKey("ec256", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      provider.GenerateKey("ec384", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: false);
      provider.GenerateKey("ec521", AsymmetricKeyAlgorithm.EcdsaP521, makeActive: false);
      provider.GenerateKey("rsa2048", AsymmetricKeyAlgorithm.Rsa2048, makeActive: false);
      provider.GenerateKey("ed25519", AsymmetricKeyAlgorithm.Ed25519, makeActive: false);

      if (MLDsa.IsSupported)
      {
         provider.GenerateKey("mldsa44", AsymmetricKeyAlgorithm.MLDsa44, makeActive: false);
         provider.GenerateKey("mldsa65", AsymmetricKeyAlgorithm.MLDsa65, makeActive: false);
         provider.GenerateKey("mldsa87", AsymmetricKeyAlgorithm.MLDsa87, makeActive: false);
      }

      return provider;
   }

   private static string FlipCharacterInSegment(string token, int segmentIndex)
   {
      var parts = token.Split('.');
      var chars = parts[segmentIndex].ToCharArray();
      var idx = chars.Length / 2;
      chars[idx] = chars[idx] == 'A' ? 'B' : 'A';
      parts[segmentIndex] = new string(chars);
      return string.Join('.', parts);
   }
}
