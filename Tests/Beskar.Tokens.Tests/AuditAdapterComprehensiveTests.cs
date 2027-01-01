using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class AuditAdapterComprehensiveTests
{
   private static readonly DateTimeOffset BaseTime = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);

   [Test]
   [Arguments("", "tenant", "global", "anonymous", 64, 1)]
   [Arguments("   ", "tenant", "global", "anonymous", 64, 1)]
   [Arguments("bad\ncat", "tenant", "global", "anonymous", 64, 1)]
   [Arguments("security.auth", "", "global", "anonymous", 64, 1)]
   [Arguments("security.auth", "bad\tscope", "global", "anonymous", 64, 1)]
   [Arguments("security.auth", "tenant", "", "anonymous", 64, 1)]
   [Arguments("security.auth", "tenant", "global", "", 64, 1)]
   [Arguments("security.auth", "tenant", "global", "anonymous", 0, 1)]
   [Arguments("security.auth", "tenant", "global", "anonymous", -5, 1)]
   [Arguments("security.auth", "tenant", "global", "anonymous", 64, 0)]
   [Arguments("security.auth", "tenant", "global", "anonymous", 64, -1)]
   public async Task AuditSinkConstructorRejectsInvalidOptions(
      string category,
      string scopeType,
      string defaultScopeId,
      string defaultActorId,
      int maxQueued,
      int drainSeconds)
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();

      var threw = false;

      try
      {
         using var _ = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
         {
            Category = category,
            ScopeType = scopeType,
            DefaultScopeId = defaultScopeId,
            DefaultActorId = defaultActorId,
            MaxQueuedEvents = maxQueued,
            ShutdownDrainTimeout = TimeSpan.FromSeconds(drainSeconds)
         });
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(TokenAuditAction.ApiKeyValidated, true, AuditSeverity.Info)]
   [Arguments(TokenAuditAction.JwtValidated, true, AuditSeverity.Info)]
   [Arguments(TokenAuditAction.PasetoValidated, true, AuditSeverity.Info)]
   [Arguments(TokenAuditAction.PasswordVerified, true, AuditSeverity.Info)]
   [Arguments(TokenAuditAction.ApiKeyCreated, true, AuditSeverity.Notice)]
   [Arguments(TokenAuditAction.ApiKeyRotated, true, AuditSeverity.Notice)]
   [Arguments(TokenAuditAction.TotpEnrolled, true, AuditSeverity.Notice)]
   [Arguments(TokenAuditAction.RecoveryCodesGenerated, true, AuditSeverity.Notice)]
   [Arguments(TokenAuditAction.PasswordRehashed, true, AuditSeverity.Notice)]
   [Arguments(TokenAuditAction.ApiKeyRevoked, true, AuditSeverity.Warning)]
   [Arguments(TokenAuditAction.TokenRevoked, true, AuditSeverity.Warning)]
   [Arguments(TokenAuditAction.TotpLockedOut, true, AuditSeverity.Warning)]
   [Arguments(TokenAuditAction.RecoveryCodeConsumed, true, AuditSeverity.Warning)]
   [Arguments(TokenAuditAction.JwtValidationFailed, false, AuditSeverity.Warning)]
   [Arguments(TokenAuditAction.ApiKeyValidationFailed, false, AuditSeverity.Warning)]
   [Arguments(TokenAuditAction.PasswordVerificationFailed, false, AuditSeverity.Warning)]
   public async Task AuditSinkMapsEveryTokenActionToExpectedSeverity(
      TokenAuditAction action,
      bool succeeded,
      AuditSeverity expectedSeverity)
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var memSink = provider.GetRequiredService<InMemoryAuditSink>();

      await using var sink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         AuditSuccessfulValidations = true
      });

      sink.Record(new TokenAuditEvent(
         TimestampUtc: BaseTime,
         Action: action,
         Format: TokenFormat.Jwt,
         Succeeded: succeeded,
         SubjectId: "user:1",
         TenantId: "acme",
         TokenId: "tok-1",
         KeyId: "k1",
         ErrorCode: succeeded ? TokenErrorCode.None : TokenErrorCode.InvalidSignature));

      await sink.FlushAsync();

      var entries = memSink.Snapshot();
      await Assert.That(entries.Count).IsEqualTo(1);
      await Assert.That(entries[0].Severity).IsEqualTo(expectedSeverity);
      await Assert.That(entries[0].EventCode).IsEqualTo($"auth.{action.ToFastString()}");
   }

   [Test]
   [Arguments(false, false, 0)]
   [Arguments(true, false, 1)]
   [Arguments(false, true, 1)]
   [Arguments(true, true, 2)]
   public async Task AuditSinkFiltersRoutineValidationsAndAllowedPermissionsByOptions(
      bool auditSuccessfulValidations,
      bool auditAllowedPermissions,
      int expectedCount)
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var memSink = provider.GetRequiredService<InMemoryAuditSink>();

      await using var sink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         AuditSuccessfulValidations = auditSuccessfulValidations,
         AuditAllowedPermissions = auditAllowedPermissions
      });

      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.JwtValidated, TokenFormat.Jwt, "u1", "acme", "j1", "k1", true, TokenErrorCode.None));
      sink.OnEvaluated(new PermissionAuditEvent(BaseTime, "u1", "acme", "res", "read", true, PermissionDenyReason.None, "items:read", string.Empty));

      await sink.FlushAsync();

      await Assert.That(memSink.Snapshot().Count).IsEqualTo(expectedCount);
   }

   [Test]
   public async Task AuditSinkSanitizesControlCharsTruncatesSurrogateSafelyAndShieldsExceptions()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      await using var provider = services.BuildServiceProvider();
      var recorder = provider.GetRequiredService<IAuditRecorder>();
      var memSink = provider.GetRequiredService<InMemoryAuditSink>();

      await using var sink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         AuditAllowedPermissions = true
      });

      var longWithSurrogate = new string('a', 127) + "\U0001F510" + "tail";
      var controlTenant = "acme\r\n\t\0corp";
      var controlActor = "\u0001\u0002";

      sink.OnEvaluated(new PermissionAuditEvent(
         TimestampUtc: BaseTime,
         SubjectId: controlActor,
         TenantId: controlTenant,
         Resource: longWithSurrogate,
         Action: "GET\r\n",
         IsAllowed: false,
         DenyReason: PermissionDenyReason.MissingPermissions,
         RequiredScopes: "items:delete",
         MissingScopes: "items:delete"));

      await sink.FlushAsync();

      var entries = memSink.Snapshot();
      await Assert.That(entries.Count).IsEqualTo(1);
      await Assert.That(entries[0].ScopeId).IsEqualTo("acmecorp");
      await Assert.That(entries[0].ActorId).IsEqualTo("anonymous");
      var targetId = entries[0].TargetId;
      await Assert.That(targetId).IsNotNull();
      await Assert.That(targetId).IsEqualTo(new string('a', 127));
      await Assert.That(entries[0].Severity).IsEqualTo(AuditSeverity.Warning);
   }

   [Test]
   public async Task AuditSinkHandlesLargeDrainTimeoutSingleShutdownWaitAndNoSpuriousDropsOnDispose()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      await using var auditProvider = services.BuildServiceProvider();
      var recorder = auditProvider.GetRequiredService<IAuditRecorder>();

      var droppedCallbacks = 0;

      using var largeTimeoutSink = new BeskarTokensAuditSink(recorder, new TokenAuditOptions
      {
         ShutdownDrainTimeout = TimeSpan.FromDays(30),
         OnTokenEventDropped = _ => Interlocked.Increment(ref droppedCallbacks)
      });

      largeTimeoutSink.Dispose();
      largeTimeoutSink.Record(new TokenAuditEvent(
         BaseTime,
         TokenAuditAction.JwtValidationFailed,
         TokenFormat.Jwt,
         "u1",
         "acme",
         null,
         null,
         false,
         TokenErrorCode.InvalidSignature));

      await Assert.That(largeTimeoutSink.TotalDropped).IsEqualTo(0L);
      await Assert.That(Volatile.Read(ref droppedCallbacks)).IsEqualTo(0);

      var blockingSink = new NonCancellableBlockingAuditSink();
      var stalledServices = new ServiceCollection();
      stalledServices.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder);
      stalledServices.AddSingleton<IAuditSink>(blockingSink);
      stalledServices.AddBeskarTokensAudit(new TokenAuditOptions
      {
         ShutdownDrainTimeout = TimeSpan.FromMilliseconds(50)
      });

      var stalledProvider = stalledServices.BuildServiceProvider();
      var stalledSink = stalledProvider.GetRequiredService<BeskarTokensAuditSink>();
      _ = stalledProvider.GetRequiredService<ITokenAuditSink>();
      _ = stalledProvider.GetRequiredService<IPermissionAuditObserver>();

      stalledSink.Record(new TokenAuditEvent(
         BaseTime,
         TokenAuditAction.JwtValidationFailed,
         TokenFormat.Jwt,
         "u1",
         "acme",
         null,
         null,
         false,
         TokenErrorCode.InvalidSignature));

      await blockingSink.WaitUntilEnteredAsync(TimeSpan.FromSeconds(5));

      await stalledSink.DisposeAsync();
      await stalledSink.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(250));
      await stalledProvider.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(250));
      blockingSink.Release();
      await blockingSink.WaitUntilExitedAsync(TimeSpan.FromSeconds(5));
   }

   [Test]
   public async Task AddBeskarTokensAuditWiresSingleSinkForBothTokenAndPermissionInterfaces()
   {
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder).AddInMemorySink();
      services.AddBeskarTokensAudit(new TokenAuditOptions { AuditAllowedPermissions = true });

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var tokenSink = provider.GetRequiredService<ITokenAuditSink>();
      var permObserver = provider.GetRequiredService<IPermissionAuditObserver>();
      var concrete = provider.GetRequiredService<BeskarTokensAuditSink>();

      await Assert.That(ReferenceEquals(tokenSink, concrete)).IsTrue();
      await Assert.That(ReferenceEquals(permObserver, concrete)).IsTrue();

      await concrete.DisposeAsync();
      await concrete.DisposeAsync();
      concrete.Dispose();

      concrete.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.JwtValidationFailed, TokenFormat.Jwt, "u1", "acme", null, null, false, TokenErrorCode.InvalidSignature));
      await concrete.FlushAsync();
   }

   [Test]
   public async Task ValidationFailureFloodDoesNotDropCriticalLifecycleOrAuthorizationDenialEvents()
   {
      var gatedSink = new GatedCollectingAuditSink();
      var services = new ServiceCollection();
      services.AddBeskarAudit(static o => o.HashChainMode = AuditHashChainMode.InRecorder);
      services.AddSingleton<IAuditSink>(gatedSink);
      services.AddBeskarTokensAudit(new TokenAuditOptions
      {
         MaxQueuedEvents = 64
      });

      await using var provider = services.BuildServiceProvider();
      var sink = provider.GetRequiredService<BeskarTokensAuditSink>();

      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.JwtValidationFailed, TokenFormat.Jwt, null, null, null, null, false, TokenErrorCode.MalformedToken));
      await gatedSink.WaitUntilFirstWriteEnteredAsync(TimeSpan.FromSeconds(5));

      for (var i = 0; i < 300; i++)
      {
         sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.JwtValidationFailed, TokenFormat.Jwt, null, null, null, null, false, TokenErrorCode.MalformedToken));
      }

      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.ApiKeyCreated, TokenFormat.ApiKey, "u1", "acme", "k-new", "pep-1", true, TokenErrorCode.None));
      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.ApiKeyRevoked, TokenFormat.ApiKey, "u1", "acme", "k-old", "pep-1", true, TokenErrorCode.None));
      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.TokenRevoked, TokenFormat.Jwt, "u1", "acme", "jti-1", null, true, TokenErrorCode.None));
      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.TotpEnrolled, TokenFormat.Totp, "u1", "acme", null, null, true, TokenErrorCode.None));
      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.TotpLockedOut, TokenFormat.Totp, "u1", "acme", null, null, true, TokenErrorCode.LockedOut));
      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.RecoveryCodeConsumed, TokenFormat.RecoveryCode, "u1", "acme", null, null, true, TokenErrorCode.None));
      sink.Record(new TokenAuditEvent(BaseTime, TokenAuditAction.ActionTokenConsumed, TokenFormat.ActionToken, "u1", "acme", "act-1", "k1", true, TokenErrorCode.None));
      sink.OnEvaluated(new PermissionAuditEvent(BaseTime, "u1", "acme", "/admin", "DELETE", false, PermissionDenyReason.MissingPermissions, "admin:root", "admin:root"));

      gatedSink.Release();
      await sink.FlushAsync();

      var recorded = gatedSink.Snapshot();
      var eventCodes = recorded.Select(static r => r.EventCode).ToHashSet(StringComparer.Ordinal);

      await Assert.That(sink.TotalDropped).IsGreaterThan(0L);
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.ApiKeyCreated.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.ApiKeyRevoked.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.TokenRevoked.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.TotpEnrolled.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.TotpLockedOut.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.RecoveryCodeConsumed.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains($"auth.{TokenAuditAction.ActionTokenConsumed.ToFastString()}")).IsTrue();
      await Assert.That(eventCodes.Contains("auth.permission.denied")).IsTrue();
   }

   private sealed class GatedCollectingAuditSink : IAuditSink
   {
      private readonly Lock _gate = new();
      private readonly List<AuditRecord> _records = [];
      private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
      private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
      private int _blockedOnce;

      public Task WaitUntilFirstWriteEnteredAsync(TimeSpan timeout)
         => _entered.Task.WaitAsync(timeout);

      public void Release()
         => _release.TrySetResult();

      public AuditRecord[] Snapshot()
      {
         lock (_gate)
         {
            return [.. _records];
         }
      }

      public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
      {
         if (Interlocked.Exchange(ref _blockedOnce, 1) == 0)
         {
            _entered.TrySetResult();
            await _release.Task.ConfigureAwait(false);
         }

         lock (_gate)
         {
            _records.Add(record);
         }
      }

      public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
      {
         if (Interlocked.Exchange(ref _blockedOnce, 1) == 0)
         {
            _entered.TrySetResult();
            await _release.Task.ConfigureAwait(false);
         }

         lock (_gate)
         {
            for (var i = 0; i < records.Count; i++)
            {
               _records.Add(records[i]);
            }
         }
      }
   }
}
