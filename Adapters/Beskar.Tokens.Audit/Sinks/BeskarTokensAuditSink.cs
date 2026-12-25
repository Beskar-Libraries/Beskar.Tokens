using System.Threading.Channels;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Audit.Sinks;

/// <summary>
/// Non-blocking dual-priority-lane sink bridging <see cref="ITokenAuditSink"/> and <see cref="IPermissionAuditObserver"/>
/// into a tamper-evident <see cref="IAuditRecorder"/> chain with deterministic <see cref="FlushAsync"/>, graceful drain,
/// priority isolation for security failures/revocations/denials, and strict zero-secret redaction.
/// </summary>
public sealed class BeskarTokensAuditSink : ITokenAuditSink, IPermissionAuditObserver, IAsyncDisposable, IDisposable
{
   private const int MinPriorityCapacity = 64;
   private const int MaxPriorityBurst = 32;
   private static readonly TimeSpan SyncDisposeTimeout = TimeSpan.FromSeconds(5);

   private readonly IAuditRecorder _auditRecorder;
   private readonly TokenAuditOptions _options;
   private readonly Channel<TokenAuditWorkItem> _priorityChannel;
   private readonly Channel<TokenAuditWorkItem> _routineChannel;
   private readonly Task _drainTask;

   private long _totalRecorded;
   private long _totalDropped;
   private long _totalFailed;
   private int _disposed;

   /// <summary>Initializes a new <see cref="BeskarTokensAuditSink"/>.</summary>
   public BeskarTokensAuditSink(
      IAuditRecorder auditRecorder,
      TokenAuditOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(auditRecorder);

      _auditRecorder = auditRecorder;
      _options = options ?? new TokenAuditOptions();

      ArgumentException.ThrowIfNullOrWhiteSpace(_options.Category);
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.ScopeType);
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.DefaultScopeId);
      ArgumentException.ThrowIfNullOrWhiteSpace(_options.DefaultActorId);
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_options.MaxQueuedEvents);

      _priorityChannel = Channel.CreateBounded<TokenAuditWorkItem>(
         new BoundedChannelOptions(Math.Max(MinPriorityCapacity, _options.MaxQueuedEvents))
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
         });

      _routineChannel = Channel.CreateBounded<TokenAuditWorkItem>(
         new BoundedChannelOptions(_options.MaxQueuedEvents)
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
         });

      _drainTask = Task.Run(DrainLoopAsync);
   }

   /// <summary>Gets the total number of security events recorded into <see cref="IAuditRecorder"/>.</summary>
   public long TotalRecorded => Volatile.Read(ref _totalRecorded);

   /// <summary>Gets the total number of events dropped due to bounded channel saturation.</summary>
   public long TotalDropped => Volatile.Read(ref _totalDropped);

   /// <summary>Gets the total number of events whose recorder write threw an exception.</summary>
   public long TotalFailed => Volatile.Read(ref _totalFailed);

   /// <inheritdoc />
   public void Record(in TokenAuditEvent auditEvent)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      if (!ShouldAuditTokenEvent(in auditEvent))
      {
         return;
      }

      var target = IsPriorityTokenEvent(in auditEvent) ? _priorityChannel : _routineChannel;

      if (!target.Writer.TryWrite(new TokenAuditWorkItem(true, auditEvent, default, null)))
      {
         Interlocked.Increment(ref _totalDropped);

         try
         {
            _options.OnTokenEventDropped?.Invoke(auditEvent);
         }
         catch
         {
            // ignored
         }
      }
   }

   /// <inheritdoc />
   public void OnEvaluated(in PermissionAuditEvent auditEvent)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         return;
      }

      if (auditEvent.IsAllowed && !_options.AuditAllowedPermissions)
      {
         return;
      }

      var target = !auditEvent.IsAllowed ? _priorityChannel : _routineChannel;

      if (!target.Writer.TryWrite(new TokenAuditWorkItem(false, default, auditEvent, null)))
      {
         Interlocked.Increment(ref _totalDropped);

         try
         {
            _options.OnPermissionEventDropped?.Invoke(auditEvent);
         }
         catch
         {
            // ignored
         }
      }
   }

   /// <summary>Waits deterministically until all events enqueued prior to this call have been written to <see cref="IAuditRecorder"/>.</summary>
   public async ValueTask FlushAsync(CancellationToken ct = default)
   {
      if (Volatile.Read(ref _disposed) != 0)
      {
         await _drainTask.WaitAsync(ct).ConfigureAwait(false);
         return;
      }

      var priorityBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var routineBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      try
      {
         await _priorityChannel.Writer.WriteAsync(new TokenAuditWorkItem(false, default, default, priorityBarrier), ct).ConfigureAwait(false);
         await _routineChannel.Writer.WriteAsync(new TokenAuditWorkItem(false, default, default, routineBarrier), ct).ConfigureAwait(false);
      }
      catch (ChannelClosedException)
      {
         await _drainTask.WaitAsync(ct).ConfigureAwait(false);
         return;
      }

      await priorityBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
      await routineBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         await _drainTask.ConfigureAwait(false);
         return;
      }

      _priorityChannel.Writer.TryComplete();
      _routineChannel.Writer.TryComplete();
      await _drainTask.ConfigureAwait(false);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) == 0)
      {
         _priorityChannel.Writer.TryComplete();
         _routineChannel.Writer.TryComplete();
      }

      _drainTask.Wait(SyncDisposeTimeout);
   }

   private bool ShouldAuditTokenEvent(in TokenAuditEvent evt)
   {
      if (!evt.Succeeded)
      {
         return true;
      }

      if (!_options.AuditSuccessfulValidations
         && evt.Action is TokenAuditAction.ApiKeyValidated or TokenAuditAction.JwtValidated or TokenAuditAction.PasetoValidated or TokenAuditAction.PasswordVerified)
      {
         return false;
      }

      return true;
   }

   private static bool IsPriorityTokenEvent(in TokenAuditEvent evt)
      => !evt.Succeeded
         || evt.Action is TokenAuditAction.ApiKeyRevoked
            or TokenAuditAction.ApiKeyRotated
            or TokenAuditAction.TokenRevoked
            or TokenAuditAction.TotpLockedOut
            or TokenAuditAction.RecoveryCodeConsumed
            or TokenAuditAction.PasswordRehashed;

   private async Task DrainLoopAsync()
   {
      var priorityOpen = true;
      var routineOpen = true;
      Task<bool>? waitPriority = null;
      Task<bool>? waitRoutine = null;

      while (priorityOpen || routineOpen)
      {
         var processed = false;
         var priorityBurst = 0;

         while (priorityOpen && priorityBurst < MaxPriorityBurst && _priorityChannel.Reader.TryRead(out var pItem))
         {
            processed = true;
            priorityBurst++;
            await ProcessItemAsync(pItem).ConfigureAwait(false);
         }

         if (routineOpen && _routineChannel.Reader.TryRead(out var rItem))
         {
            processed = true;
            await ProcessItemAsync(rItem).ConfigureAwait(false);
         }

         if (processed)
         {
            continue;
         }

         if (waitPriority is { IsCompleted: true })
         {
            if (waitPriority.IsCompletedSuccessfully && !waitPriority.Result)
            {
               priorityOpen = false;
            }

            waitPriority = null;
         }

         if (waitRoutine is { IsCompleted: true })
         {
            if (waitRoutine.IsCompletedSuccessfully && !waitRoutine.Result)
            {
               routineOpen = false;
            }

            waitRoutine = null;
         }

         if (!priorityOpen && !routineOpen)
         {
            break;
         }

         if (priorityOpen && routineOpen)
         {
            waitPriority ??= _priorityChannel.Reader.WaitToReadAsync(CancellationToken.None).AsTask();
            waitRoutine ??= _routineChannel.Reader.WaitToReadAsync(CancellationToken.None).AsTask();
            await Task.WhenAny(waitPriority, waitRoutine).ConfigureAwait(false);
         }
         else if (priorityOpen)
         {
            priorityOpen = waitPriority is not null
               ? await waitPriority.ConfigureAwait(false)
               : await _priorityChannel.Reader.WaitToReadAsync(CancellationToken.None).ConfigureAwait(false);
            waitPriority = null;
         }
         else
         {
            routineOpen = waitRoutine is not null
               ? await waitRoutine.ConfigureAwait(false)
               : await _routineChannel.Reader.WaitToReadAsync(CancellationToken.None).ConfigureAwait(false);
            waitRoutine = null;
         }
      }
   }

   private async ValueTask ProcessItemAsync(TokenAuditWorkItem item)
   {
      if (item.FlushBarrier is not null)
      {
         item.FlushBarrier.TrySetResult();
         return;
      }

      try
      {
         if (item.IsTokenEvent)
         {
            var evt = item.TokenEvent;
            var eventCode = $"auth.{evt.Action.ToFastString()}";
            var severity = !evt.Succeeded || evt.Action is TokenAuditAction.ApiKeyRevoked or TokenAuditAction.TokenRevoked or TokenAuditAction.TotpLockedOut
               ? _options.SecuritySeverity
               : evt.Action is TokenAuditAction.ApiKeyCreated or TokenAuditAction.ApiKeyRotated or TokenAuditAction.TotpEnrolled or TokenAuditAction.RecoveryCodesGenerated or TokenAuditAction.PasswordRehashed
                  ? _options.MutationSeverity
                  : _options.RoutineSeverity;

            var message = evt.Succeeded
               ? $"Auth event '{evt.Action.ToFastString()}' ({evt.Format.ToFastString()}) succeeded."
               : $"Auth event '{evt.Action.ToFastString()}' ({evt.Format.ToFastString()}) failed ({evt.ErrorCode.ToFastString()}).";

            await _auditRecorder.RecordRawAsync(
               eventCode: eventCode,
               scopeType: _options.ScopeType,
               scopeId: string.IsNullOrWhiteSpace(evt.TenantId) ? _options.DefaultScopeId : evt.TenantId,
               actorId: string.IsNullOrWhiteSpace(evt.SubjectId) ? _options.DefaultActorId : evt.SubjectId,
               targetId: evt.TokenId ?? evt.KeyId,
               fields: (ref AuditExtraFieldsWriter fields) => WriteTokenFields(ref fields, in evt),
               message: message,
               severity: severity,
               category: _options.Category,
               ct: CancellationToken.None).ConfigureAwait(false);
         }
         else
         {
            var evt = item.PermissionEvent;
            var eventCode = evt.IsAllowed ? "auth.permission.allowed" : "auth.permission.denied";
            var severity = evt.IsAllowed ? _options.RoutineSeverity : _options.SecuritySeverity;
            var message = evt.IsAllowed
               ? $"Permission check allowed on '{evt.Resource ?? "resource"}'."
               : $"Permission check denied ({evt.DenyReason.ToFastString()}) on '{evt.Resource ?? "resource"}'.";

            await _auditRecorder.RecordRawAsync(
               eventCode: eventCode,
               scopeType: _options.ScopeType,
               scopeId: string.IsNullOrWhiteSpace(evt.TenantId) ? _options.DefaultScopeId : evt.TenantId,
               actorId: string.IsNullOrWhiteSpace(evt.SubjectId) ? _options.DefaultActorId : evt.SubjectId,
               targetId: evt.Resource,
               fields: (ref AuditExtraFieldsWriter fields) => WritePermissionFields(ref fields, in evt),
               message: message,
               severity: severity,
               category: _options.Category,
               ct: CancellationToken.None).ConfigureAwait(false);
         }

         Interlocked.Increment(ref _totalRecorded);
      }
      catch (Exception ex)
      {
         Interlocked.Increment(ref _totalFailed);

         try
         {
            _options.OnRecorderException?.Invoke(ex);
         }
         catch
         {
            // ignored
         }
      }
   }

   private static void WriteTokenFields(ref AuditExtraFieldsWriter fields, in TokenAuditEvent evt)
   {
      fields.Add("action", evt.Action.ToFastString());
      fields.Add("format", evt.Format.ToFastString());
      fields.Add("succeeded", evt.Succeeded);
      fields.Add("occurredAtUtc", evt.TimestampUtc);

      if (!string.IsNullOrEmpty(evt.TokenId))
      {
         fields.Add("tokenId", evt.TokenId);
      }

      if (!string.IsNullOrEmpty(evt.KeyId))
      {
         fields.Add("keyId", evt.KeyId);
      }

      if (evt.ErrorCode != TokenErrorCode.None)
      {
         fields.Add("errorCode", evt.ErrorCode.ToFastString());
      }
   }

   private static void WritePermissionFields(ref AuditExtraFieldsWriter fields, in PermissionAuditEvent evt)
   {
      fields.Add("allowed", evt.IsAllowed);
      fields.Add("denyReason", evt.DenyReason.ToFastString());
      fields.Add("occurredAtUtc", evt.TimestampUtc);

      if (!string.IsNullOrEmpty(evt.Action))
      {
         fields.Add("action", evt.Action);
      }

      if (!string.IsNullOrEmpty(evt.RequiredScopes))
      {
         fields.Add("requiredScopes", evt.RequiredScopes);
      }

      if (!string.IsNullOrEmpty(evt.MissingScopes))
      {
         fields.Add("missingScopes", evt.MissingScopes);
      }
   }
}
