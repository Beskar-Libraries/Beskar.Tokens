using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Permissions.DependencyInjection;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Pipelines;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class MemoryLeakAndResourceLifetimeTests
{
   [Test]
   public async Task ZeroingPooledBufferWriterReturnsGrownBuffersAndSurvivesHighChurn()
   {
      var payload = new byte[4096];
      Array.Fill(payload, (byte)0xAB);

      for (var i = 0; i < 250; i++)
      {
         using var writer = new ZeroingPooledBufferWriter(64);

         for (var chunk = 0; chunk < 4; chunk++)
         {
            var span = writer.GetSpan(payload.Length);
            payload.CopyTo(span);
            writer.Advance(payload.Length);
         }

         await Assert.That(writer.WrittenSpan.Length).IsEqualTo(payload.Length * 4);
      }

      var manual = new ZeroingPooledBufferWriter(64);
      var target = manual.GetSpan(128);
      target[..128].Fill(0x5A);
      manual.Advance(128);
      manual.Dispose();
      manual.Dispose();

      var threw = false;

      try
      {
         _ = manual.GetSpan(16);
      }
      catch (ObjectDisposedException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task AsymmetricKeyProviderEnforcesCapacityPrunesExpiredHandlesAndDisposesCleanly()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock, maxKeys: 16);

      for (var i = 0; i < 16; i++)
      {
         provider.GenerateKey($"ed-{i}", AsymmetricKeyAlgorithm.Ed25519, makeActive: true, lifetime: TimeSpan.FromMinutes(5));
      }

      await Assert.That(provider.Count).IsEqualTo(16);

      var capThrew = false;

      try
      {
         provider.GenerateKey("ed-overflow", AsymmetricKeyAlgorithm.Ed25519, makeActive: true, lifetime: TimeSpan.FromMinutes(5));
      }
      catch (InvalidOperationException)
      {
         capThrew = true;
      }

      await Assert.That(capThrew).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(10));

      provider.GenerateKey("ed-fresh", AsymmetricKeyAlgorithm.Ed25519, makeActive: true, lifetime: TimeSpan.FromMinutes(5));
      await Assert.That(provider.Count).IsEqualTo(1);

      provider.GenerateKey("ec-exp", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true, lifetime: TimeSpan.FromMinutes(5));
      await Assert.That(provider.Count).IsEqualTo(2);

      clock.Advance(TimeSpan.FromMinutes(10));
      var pruned = provider.PruneExpiredKeys();
      await Assert.That(pruned).IsEqualTo(2);
      await Assert.That(provider.Count).IsEqualTo(0);

      provider.GenerateKey("ec-live", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      provider.Dispose();
      provider.Dispose();

      await Assert.That(provider.Count).IsEqualTo(0);
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(0);
      await Assert.That(provider.PruneExpiredKeys()).IsEqualTo(0);

      var sigBuf = new byte[64];
      var signAfterDispose = provider.TrySignJwt(JwtAlgorithm.ES256, "abc"u8, sigBuf, out _);
      await Assert.That(signAfterDispose.Failed).IsTrue();
      await Assert.That(signAfterDispose.Error.Code).IsEqualTo(TokenErrorCode.Disposed);

      var verifyAfterDispose = provider.TryVerifyJwt(JwtAlgorithm.ES256, "ec-live".AsSpan(), "abc"u8, sigBuf);
      await Assert.That(verifyAfterDispose.Failed).IsTrue();
      await Assert.That(verifyAfterDispose.Error.Code).IsEqualTo(TokenErrorCode.Disposed);

      var mutatorThrew = false;

      try
      {
         provider.GenerateKey("after-dispose", AsymmetricKeyAlgorithm.Ed25519);
      }
      catch (ObjectDisposedException)
      {
         mutatorThrew = true;
      }

      await Assert.That(mutatorThrew).IsTrue();
   }

   [Test]
   public async Task SymmetricKeyProviderEnforcesCapacityPrunesExpiredKeysAndReleasesRevokedKeyMaterial()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
      using var provider = new InMemorySymmetricTokenKeyProvider(clock, maxKeys: 16);

      for (var i = 0; i < 16; i++)
      {
         provider.RotateRandom(32, "rot", TimeSpan.FromMinutes(5));
      }

      await Assert.That(provider.Count).IsEqualTo(16);

      var capThrew = false;

      try
      {
         provider.RotateRandom(32, "rot", TimeSpan.FromMinutes(5));
      }
      catch (InvalidOperationException)
      {
         capThrew = true;
      }

      await Assert.That(capThrew).IsTrue();

      clock.Advance(TimeSpan.FromMinutes(10));
      var rotatedId = provider.RotateRandom(32, "rot", TimeSpan.FromMinutes(5));
      await Assert.That(provider.Count).IsEqualTo(1);
      await Assert.That(provider.RevokeKey(rotatedId)).IsTrue();

      var freshKey = new byte[32];
      RandomNumberGenerator.Fill(freshKey);
      provider.AddOrRotateKey("exp-1", freshKey, makeActive: true, clock.GetUtcNow().AddMinutes(2));
      clock.Advance(TimeSpan.FromMinutes(5));

      var pruned = provider.PruneExpiredKeys();
      await Assert.That(pruned).IsEqualTo(1);
      await Assert.That(provider.Count).IsEqualTo(1);

      provider.Dispose();
      provider.Dispose();
      await Assert.That(provider.Count).IsEqualTo(0);
   }

   [Test]
   public async Task BoundedSecurityStoresMaintainStrictUpperBoundsUnderHighChurnAndExpiry()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
      var revocations = new InMemoryTokenRevocationProvider(clock, maxEntries: 64, pruneThreshold: 64, failClosedOnActiveEviction: false);
      var mfaReplay = new InMemoryMfaReplayStore(clock, maxSubjects: 64, failClosedOnActiveEviction: false);
      var consumption = new InMemoryOneTimeTokenConsumptionStore(clock, maxEntries: 64, failClosedOnActiveEviction: false);
      var apiKeys = new InMemoryApiKeyStore(maxRecords: 64);

      for (var wave = 0; wave < 10; wave++)
      {
         var exp = clock.GetUtcNow().AddMinutes(1);

         for (var i = 0; i < 100; i++)
         {
            var id = $"w{wave}-i{i}";
            revocations.Revoke(id, exp);
            mfaReplay.TryConsumeTimeStep(id, wave + 1, exp);
            consumption.TryConsume(id, 1, exp);
         }

         await Assert.That(revocations.Count).IsLessThanOrEqualTo(64);
         await Assert.That(mfaReplay.Count).IsLessThanOrEqualTo(64);
         await Assert.That(consumption.Count).IsLessThanOrEqualTo(64);

         clock.Advance(TimeSpan.FromMinutes(2));
      }

      for (var i = 0; i < 64; i++)
      {
         var rec = new ApiKeyRecord
         {
            PublicId = $"pub{i}",
            OwnerId = "owner-1",
            Prefix = "bsk",
            Environment = ApiKeyEnvironment.Live,
            EnvironmentSegment = "live",
            PepperKeyId = "sym-v1",
            Salt = new byte[16],
            SecretHash = new byte[32],
            CreatedAtUtc = clock.GetUtcNow()
         };
         var stored = await apiKeys.StoreAsync(rec);
         await Assert.That(stored.Failed).IsFalse();
      }

      var overflow = await apiKeys.StoreAsync(new ApiKeyRecord
      {
         PublicId = "pub-overflow",
         OwnerId = "owner-1",
         Prefix = "bsk",
         Environment = ApiKeyEnvironment.Live,
         EnvironmentSegment = "live",
         PepperKeyId = "sym-v1",
         Salt = new byte[16],
         SecretHash = new byte[32],
         CreatedAtUtc = clock.GetUtcNow()
      });
      await Assert.That(overflow.Failed).IsTrue();
      await Assert.That(apiKeys.Count).IsEqualTo(64);
   }

   [Test]
   public async Task PipelinePrincipalOriginDoesNotRetainGarbageCollectedPrincipals()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "pipe", clock);
      var apiKeyService = new ApiKeyService(new InMemoryApiKeyStore(), sym, timeProvider: clock);
      var issued = (await apiKeyService.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "pipe-owner",
         Scopes = ["orders:read"]
      })).Success!;

      var authenticator = new CompositePipelineTokenAuthenticator(apiKeyService: apiKeyService);
      var weakRefs = AuthenticateEphemeralApiKeyPrincipals(authenticator, issued.PlaintextKey, 100);
      ForceFullGarbageCollection();

      var stillAlive = 0;

      for (var i = 0; i < weakRefs.Length; i++)
      {
         if (weakRefs[i].IsAlive)
         {
            stillAlive++;
         }
      }

      await Assert.That(stillAlive).IsEqualTo(0);
   }

   [Test]
   public async Task AuditSinkDisposesShutdownCtsAndAllowsGarbageCollectionEvenWhenRecorderDelaysExit()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
      var nonCancellableSink = new NonCancellableBlockingAuditSink();
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddSink(nonCancellableSink);
      await using var auditProvider = services.BuildServiceProvider();
      var recorder = auditProvider.GetRequiredService<IAuditRecorder>();

      var sinkWeak = await CreateBlockAndSyncDisposeAuditSinkAsync(recorder, nonCancellableSink, clock.GetUtcNow());

      nonCancellableSink.Release();
      await nonCancellableSink.WaitUntilExitedAsync(TimeSpan.FromSeconds(5));

      var collected = false;

      for (var attempt = 0; attempt < 10; attempt++)
      {
         ForceFullGarbageCollection();

         if (!sinkWeak.IsAlive)
         {
            collected = true;
            break;
         }

         await Task.Delay(25);
      }

      await Assert.That(collected).IsTrue();
   }

   [Test]
   public async Task DisposedServiceProviderGraphHasZeroStaticRootRetentionsAndIsGarbageCollected()
   {
      var refs = await BuildUseAndDisposeFullDiGraphAsync();
      var allCollected = false;

      for (var attempt = 0; attempt < 10; attempt++)
      {
         ForceFullGarbageCollection();

         if (!refs.Provider.IsAlive && !refs.AuditSink.IsAlive && !refs.SymmetricKeys.IsAlive && !refs.AsymmetricKeys.IsAlive)
         {
            allCollected = true;
            break;
         }

         await Task.Delay(25);
      }

      await Assert.That(allCollected).IsTrue();
   }

   [MethodImpl(MethodImplOptions.NoInlining)]
   private static WeakReference[] AuthenticateEphemeralApiKeyPrincipals(
      CompositePipelineTokenAuthenticator authenticator,
      string apiKey,
      int count)
   {
      var refs = new WeakReference[count];

      for (var i = 0; i < count; i++)
      {
         if (authenticator.TryAuthenticate(apiKey.AsSpan(), out var principal) && principal is not null)
         {
            refs[i] = new WeakReference(principal);
         }
      }

      return refs;
   }

   [MethodImpl(MethodImplOptions.NoInlining)]
   private static async Task<WeakReference> CreateBlockAndSyncDisposeAuditSinkAsync(
      IAuditRecorder recorder,
      NonCancellableBlockingAuditSink blockingSink,
      DateTimeOffset now)
   {
      var auditSink = new BeskarTokensAuditSink(
         recorder,
         new TokenAuditOptions
         {
            ShutdownDrainTimeout = TimeSpan.FromMilliseconds(25)
         });

      var evt = new TokenAuditEvent(
         now,
         TokenAuditAction.JwtValidationFailed,
         TokenFormat.Jwt,
         "u1",
         "t1",
         "jti-1",
         "k1",
         false,
         TokenErrorCode.InvalidSignature);
      auditSink.Record(in evt);

      await blockingSink.WaitUntilEnteredAsync(TimeSpan.FromSeconds(5));
      auditSink.Dispose();
      auditSink.Dispose();

      return new WeakReference(auditSink);
   }

   [MethodImpl(MethodImplOptions.NoInlining)]
   private static async Task<(WeakReference Provider, WeakReference AuditSink, WeakReference SymmetricKeys, WeakReference AsymmetricKeys)> BuildUseAndDisposeFullDiGraphAsync()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder).AddSink(new InMemoryAuditSink());
      services.AddBeskarTokens();
      services.AddBeskarTokensAudit();
      services.AddBeskarPermissionSet<TestApiPermissionMask, TestApiPermissionCatalog>();

      var provider = services.BuildServiceProvider();
      var auditSink = provider.GetRequiredService<BeskarTokensAuditSink>();
      var sym = provider.GetRequiredService<ISymmetricTokenKeyProvider>();
      var asym = (InMemoryAsymmetricTokenKeyProvider)provider.GetRequiredService<IAsymmetricTokenKeyProvider>();
      var jwt = provider.GetRequiredService<IJwtTokenService>();

      asym.GenerateKey("di-ec", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      var tok = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         Subject = "gc-user",
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      _ = jwt.Validate(tok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES256] });
      await auditSink.FlushAsync();

      var refs = (
         new WeakReference(provider),
         new WeakReference(auditSink),
         new WeakReference(sym),
         new WeakReference(asym));

      await provider.DisposeAsync();
      return refs;
   }

   private static void ForceFullGarbageCollection()
   {
      GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
      GC.WaitForPendingFinalizers();
      GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
   }
}
