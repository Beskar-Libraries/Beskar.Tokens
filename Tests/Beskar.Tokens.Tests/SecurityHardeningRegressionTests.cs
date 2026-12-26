using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class SecurityHardeningRegressionTests
{
   [Test]
   public async Task RecoveryCodesRemainValidAfterSymmetricPepperKeyRotation()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var pepperRing = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "mfa-pep", clock);
      var totp = new TotpService(new InMemoryMfaReplayStore(clock), pepperRing, timeProvider: clock);

      var batchV1 = totp.GenerateRecoveryCodes(count: 3).Success;
      await Assert.That(batchV1.HashedCodes[0].PepperKeyId).IsEqualTo("mfa-pep-v1");

      pepperRing.RotateRandom(32, "mfa-pep");
      var batchV2 = totp.GenerateRecoveryCodes(count: 2).Success;
      await Assert.That(batchV2.HashedCodes[0].PepperKeyId).IsNotEqualTo("mfa-pep-v1");

      var v1Verify = totp.VerifyRecoveryCode(batchV1.PlaintextCodes[1].AsSpan(), batchV1.HashedCodes);
      var v2Verify = totp.VerifyRecoveryCode(batchV2.PlaintextCodes[0].AsSpan(), batchV2.HashedCodes);
      await Assert.That(v1Verify.Failed).IsFalse();
      await Assert.That(v1Verify.Success).IsEqualTo(1);
      await Assert.That(v2Verify.Failed).IsFalse();
      await Assert.That(v2Verify.Success).IsEqualTo(0);
   }

   [Test]
   public async Task ReservedAndDuplicateCustomClaimsAreRejectedOnJwtPasetoAndActionTokens()
   {
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "claims");
      var jwt = new JwtTokenService(sym);
      var paseto = new PasetoTokenService(sym);
      var actions = new ActionTokenService(sym, new InMemoryOneTimeTokenConsumptionStore());

      var jwtReserved = jwt.Issue(new JwtIssueRequest { Subject = "u1", CustomClaims = [new TokenClaim("sub", "spoof")] });
      var jwtDup = jwt.Issue(new JwtIssueRequest { Subject = "u1", CustomClaims = [new TokenClaim("tier", "a"), new TokenClaim("tier", "b")] });
      await Assert.That(jwtReserved.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
      await Assert.That(jwtDup.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var pasetoReserved = paseto.Issue(new PasetoIssueRequest { Subject = "u1", CustomClaims = [new TokenClaim("exp", "9999")] });
      await Assert.That(pasetoReserved.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);

      var actReserved = actions.Issue(new ActionTokenRequest { SubjectId = "u1", Metadata = [new TokenClaim("pur", "99")] });
      await Assert.That(actReserved.Error.Code).IsEqualTo(TokenErrorCode.InvalidArgument);
   }

   [Test]
   public async Task PasetoRejectsWhitespacePrefixedDuplicateKeyJsonFooter()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      var key = Convert.FromHexString("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f");
      using var sym = new InMemorySymmetricTokenKeyProvider("k1", key, clock);
      var paseto = new PasetoTokenService(sym, timeProvider: clock);

      var badFooter = Encoding.UTF8.GetBytes("   {\"kid\":\"k1\",\"kid\":\"k2\"}");
      var payload = Encoding.UTF8.GetBytes("{\"sub\":\"u1\",\"exp\":\"2027-01-01T00:00:00Z\"}");
      var forgedToken = PasetoTokenService.EncryptV4LocalRaw(key, new byte[32], payload, badFooter, []);

      var res = paseto.Validate(forgedToken.AsSpan());
      await Assert.That(res.Error.Code).IsEqualTo(TokenErrorCode.InvalidFooter);

      var escapedDupPayload = Encoding.UTF8.GetBytes("{\"sub\":\"user\",\"\\u0073ub\":\"admin\",\"exp\":\"2027-01-01T00:00:00Z\"}");
      var escapedDupToken = PasetoTokenService.EncryptV4LocalRaw(key, new byte[32], escapedDupPayload, [], []);
      var escapedRes = paseto.Validate(escapedDupToken.AsSpan());
      await Assert.That(escapedRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
   }

   [Test]
   public async Task ActionTokenEnforcesBidirectionalContextBindingAndRequireEncryptedDowngradeProtection()
   {
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "act-sec");
      var svc = new ActionTokenService(sym, new InMemoryOneTimeTokenConsumptionStore());

      var unboundSigned = svc.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.PasswordReset,
         SubjectId = "u1",
         EncryptPayload = false,
         BindingContext = null
      }).Success;

      var requireEncryptedRes = svc.Validate(unboundSigned.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         RequireEncrypted = true,
         Consume = false
      });
      await Assert.That(requireEncryptedRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedVersion);

      var expectBindingRes = svc.Validate(unboundSigned.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = "session-123",
         Consume = false
      });
      await Assert.That(expectBindingRes.Error.Code).IsEqualTo(TokenErrorCode.BindingMismatch);

      var boundSigned = svc.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.PasswordReset,
         SubjectId = "u1",
         EncryptPayload = false,
         BindingContext = "session-123"
      }).Success;

      var missingBindingRes = svc.Validate(boundSigned.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = null,
         Consume = false
      });
      var emptyBindingRes = svc.Validate(boundSigned.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = string.Empty,
         Consume = false
      });
      var wrongBindingRes = svc.Validate(boundSigned.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = "session-other",
         Consume = false
      });
      var matchingBindingRes = svc.Validate(boundSigned.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = "session-123",
         Consume = false
      });

      await Assert.That(missingBindingRes.Error.Code).IsEqualTo(TokenErrorCode.BindingMismatch);
      await Assert.That(emptyBindingRes.Error.Code).IsEqualTo(TokenErrorCode.BindingMismatch);
      await Assert.That(wrongBindingRes.Error.Code).IsEqualTo(TokenErrorCode.BindingMismatch);
      await Assert.That(matchingBindingRes.Failed).IsFalse();
   }

   [Test]
   public async Task ApiKeyRotateExtendsExpiryAndMiddlewareRejectsDuplicateAuthHeaders()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "api-rot", clock);
      var apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), sym, timeProvider: clock);

      var original = (await apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-1",
         ExpiresAtUtc = clock.GetUtcNow().AddHours(2)
      })).Success;

      var extendedExpiry = clock.GetUtcNow().AddDays(90);
      var rotated = (await apiKeys.RotateAsync(original.Record.PublicId, TimeSpan.FromMinutes(15), extendedExpiry)).Success;
      await Assert.That(rotated.Record.ExpiresAtUtc).IsEqualTo(extendedExpiry);

      var nextCalled = false;
      var mw = new BeskarTokenAuthenticationMiddleware(
         _ =>
         {
            nextCalled = true;
            return Task.CompletedTask;
         },
         apiKeyService: apiKeys);

      var dupHeaderCtx = new DefaultHttpContext();
      dupHeaderCtx.Response.Body = new MemoryStream();
      dupHeaderCtx.Request.Headers["X-Api-Key"] = new StringValues([original.PlaintextKey, rotated.PlaintextKey]);
      await mw.InvokeAsync(dupHeaderCtx);
      await Assert.That(nextCalled).IsFalse();
      await Assert.That(dupHeaderCtx.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);

      var dupAuthCtx = new DefaultHttpContext();
      dupAuthCtx.Response.Body = new MemoryStream();
      dupAuthCtx.Request.Headers["Authorization"] = new StringValues(["Bearer a.b.c", "Bearer d.e.f"]);
      await mw.InvokeAsync(dupAuthCtx);
      await Assert.That(nextCalled).IsFalse();
      await Assert.That(dupAuthCtx.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);
   }

   [Test]
   public async Task Ed25519DeterministicMultiSeedAndMultiLengthFuzzPassesAndRsaWeakKeyIsRejected()
   {
      var ed = Ed25519Provider.Instance;
      var rng = new Random(20261223);
      int[] lengths = [0, 1, 7, 31, 32, 63, 64, 127, 128, 513];
      var seed = new byte[32];
      var pub = new byte[32];
      var sig = new byte[64];

      for (var i = 0; i < 20; i++)
      {
         rng.NextBytes(seed);
         ed.DerivePublicKey(seed, pub);
         var msg = new byte[lengths[i % lengths.Length]];
         rng.NextBytes(msg);

         ed.Sign(seed, pub, msg, sig);
         await Assert.That(ed.Verify(pub, msg, sig)).IsTrue();

         sig[0] ^= 0x01;
         await Assert.That(ed.Verify(pub, msg, sig)).IsFalse();
      }

      using var weakRsa = RSA.Create(1024);
      var weakPem = weakRsa.ExportRSAPrivateKeyPem();
      using var asym = new InMemoryAsymmetricTokenKeyProvider();

      var threw = false;

      try
      {
         asym.ImportRsaPem("weak", weakPem.AsSpan());
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }
}
