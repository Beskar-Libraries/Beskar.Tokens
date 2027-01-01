using System.Text;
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
   private const int MaxScopeTypeLength = 64;
   private const int MaxIdentifierLength = 128;
   private const int MaxMessageLength = 1024;
   private static readonly TimeSpan MaxDrainTimeout = TimeSpan.FromMilliseconds(int.MaxValue);

   private readonly IAuditRecorder _auditRecorder;
   private readonly TokenAuditOptions _options;
   private readonly TimeSpan _shutdownDrainTimeout;
   private readonly Channel<TokenAuditWorkItem> _priorityChannel;
   private readonly Channel<TokenAuditWorkItem> _failureChannel;
   private readonly Channel<TokenAuditWorkItem> _routineChannel;
   private readonly CancellationTokenSource _shutdownCts = new();
   private readonly TaskCompletionSource _disposeComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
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

      ValidateOptionString(_options.Category, MaxIdentifierLength, nameof(options));
      ValidateOptionString(_options.ScopeType, MaxScopeTypeLength, nameof(options));
      ValidateOptionString(_options.DefaultScopeId, MaxIdentifierLength, nameof(options));
      ValidateOptionString(_options.DefaultActorId, MaxIdentifierLength, nameof(options));
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_options.MaxQueuedEvents);

      if (_options.ShutdownDrainTimeout <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(options), "ShutdownDrainTimeout must be positive.");
      }

      _shutdownDrainTimeout = _options.ShutdownDrainTimeout > MaxDrainTimeout
         ? MaxDrainTimeout
         : _options.ShutdownDrainTimeout;

      _priorityChannel = Channel.CreateBounded<TokenAuditWorkItem>(
         new BoundedChannelOptions(Math.Max(MinPriorityCapacity, _options.MaxQueuedEvents))
         {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait
         });

      _failureChannel = Channel.CreateBounded<TokenAuditWorkItem>(
         new BoundedChannelOptions(_options.MaxQueuedEvents)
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

      using (ExecutionContext.SuppressFlow())
      {
         _drainTask = Task.Run(DrainLoopAsync);
      }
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

      var target = SelectTokenEventChannel(in auditEvent);

      if (!target.Writer.TryWrite(new TokenAuditWorkItem(true, auditEvent, default, null)))
      {
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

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
         if (Volatile.Read(ref _disposed) != 0)
         {
            return;
         }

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
      var failureBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
      var routineBarrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      try
      {
         await _priorityChannel.Writer.WriteAsync(new TokenAuditWorkItem(false, default, default, priorityBarrier), ct).ConfigureAwait(false);
         await _failureChannel.Writer.WriteAsync(new TokenAuditWorkItem(false, default, default, failureBarrier), ct).ConfigureAwait(false);
         await _routineChannel.Writer.WriteAsync(new TokenAuditWorkItem(false, default, default, routineBarrier), ct).ConfigureAwait(false);
      }
      catch (ChannelClosedException)
      {
         await _drainTask.WaitAsync(ct).ConfigureAwait(false);
         return;
      }

      await priorityBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
      await failureBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
      await routineBarrier.Task.WaitAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (Interlocked.Exchange(ref _disposed, 1) == 0)
      {
         _priorityChannel.Writer.TryComplete();
         _failureChannel.Writer.TryComplete();
         _routineChannel.Writer.TryComplete();

         try
         {
            await _drainTask.WaitAsync(_shutdownDrainTimeout).ConfigureAwait(false);
         }
         catch (TimeoutException)
         {
            _shutdownCts.Cancel();

            try
            {
               await _drainTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
               // ignored
            }
            catch (TimeoutException)
            {
               // ignored
            }
         }
         catch (OperationCanceledException)
         {
            // ignored
         }
         finally
         {
            if (_drainTask.IsCompleted)
            {
               _shutdownCts.Dispose();
            }
            else
            {
               _ = _drainTask.ContinueWith(
                  static (_, state) => ((CancellationTokenSource)state!).Dispose(),
                  _shutdownCts,
                  CancellationToken.None,
                  TaskContinuationOptions.ExecuteSynchronously,
                  TaskScheduler.Default);
            }

            _disposeComplete.TrySetResult();
         }

         return;
      }

      await _disposeComplete.Task.ConfigureAwait(false);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) == 0)
      {
         try
         {
            _priorityChannel.Writer.TryComplete();
            _failureChannel.Writer.TryComplete();
            _routineChannel.Writer.TryComplete();

            if (!_drainTask.Wait(_shutdownDrainTimeout))
            {
               _shutdownCts.Cancel();

               try
               {
                  _drainTask.Wait(TimeSpan.FromSeconds(1));
               }
               catch
               {
                  // ignored
               }
            }
         }
         finally
         {
            if (_drainTask.IsCompleted)
            {
               _shutdownCts.Dispose();
            }
            else
            {
               _ = _drainTask.ContinueWith(
                  static (_, state) => ((CancellationTokenSource)state!).Dispose(),
                  _shutdownCts,
                  CancellationToken.None,
                  TaskContinuationOptions.ExecuteSynchronously,
                  TaskScheduler.Default);
            }

            _disposeComplete.TrySetResult();
         }

         return;
      }

      _disposeComplete.Task.GetAwaiter().GetResult();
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

   private Channel<TokenAuditWorkItem> SelectTokenEventChannel(in TokenAuditEvent evt)
   {
      if (IsValidationFailureAction(evt.Action))
      {
         return _failureChannel;
      }

      if (!evt.Succeeded || IsPriorityLifecycleAction(evt.Action))
      {
         return _priorityChannel;
      }

      return _routineChannel;
   }

   private static bool IsValidationFailureAction(TokenAuditAction action)
      => action is TokenAuditAction.ApiKeyValidationFailed
         or TokenAuditAction.JwtValidationFailed
         or TokenAuditAction.PasetoValidationFailed
         or TokenAuditAction.ActionTokenValidationFailed
         or TokenAuditAction.TotpVerificationFailed
         or TokenAuditAction.RecoveryCodeFailed
         or TokenAuditAction.PasswordVerificationFailed;

   private static bool IsPriorityLifecycleAction(TokenAuditAction action)
      => action is TokenAuditAction.ApiKeyCreated
         or TokenAuditAction.ApiKeyRevoked
         or TokenAuditAction.ApiKeyRotated
         or TokenAuditAction.TokenRevoked
         or TokenAuditAction.ActionTokenConsumed
         or TokenAuditAction.TotpEnrolled
         or TokenAuditAction.TotpLockedOut
         or TokenAuditAction.RecoveryCodesGenerated
         or TokenAuditAction.RecoveryCodeConsumed
         or TokenAuditAction.PasswordRehashed;

   private async Task DrainLoopAsync()
   {
      var shutdownToken = _shutdownCts.Token;
      var priorityOpen = true;
      var routineOpen = true;
      var failureOpen = true;
      Task<bool>? waitPriority = null;
      Task<bool>? waitRoutine = null;
      Task<bool>? waitFailure = null;
      var pendingWaits = new List<Task>(3);

      try
      {
         while (priorityOpen || routineOpen || failureOpen)
         {
            shutdownToken.ThrowIfCancellationRequested();

            var processed = false;
            var priorityBurst = 0;

            while (priorityOpen && priorityBurst < MaxPriorityBurst && _priorityChannel.Reader.TryRead(out var pItem))
            {
               processed = true;
               priorityBurst++;
               await ProcessItemAsync(pItem, shutdownToken).ConfigureAwait(false);
            }

            if (routineOpen && _routineChannel.Reader.TryRead(out var rItem))
            {
               processed = true;
               await ProcessItemAsync(rItem, shutdownToken).ConfigureAwait(false);
            }

            if (failureOpen && _failureChannel.Reader.TryRead(out var fItem))
            {
               processed = true;
               await ProcessItemAsync(fItem, shutdownToken).ConfigureAwait(false);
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

            if (waitFailure is { IsCompleted: true })
            {
               if (waitFailure.IsCompletedSuccessfully && !waitFailure.Result)
               {
                  failureOpen = false;
               }

               waitFailure = null;
            }

            if (!priorityOpen && !routineOpen && !failureOpen)
            {
               break;
            }

            pendingWaits.Clear();

            if (priorityOpen)
            {
               waitPriority ??= _priorityChannel.Reader.WaitToReadAsync(shutdownToken).AsTask();
               pendingWaits.Add(waitPriority);
            }

            if (routineOpen)
            {
               waitRoutine ??= _routineChannel.Reader.WaitToReadAsync(shutdownToken).AsTask();
               pendingWaits.Add(waitRoutine);
            }

            if (failureOpen)
            {
               waitFailure ??= _failureChannel.Reader.WaitToReadAsync(shutdownToken).AsTask();
               pendingWaits.Add(waitFailure);
            }

            if (pendingWaits.Count == 1)
            {
               await pendingWaits[0].ConfigureAwait(false);
            }
            else
            {
               await Task.WhenAny(pendingWaits).ConfigureAwait(false);
            }
         }
      }
      catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
      {
         // ignored
      }
      finally
      {
         CancelPendingBarriers(_priorityChannel);
         CancelPendingBarriers(_failureChannel);
         CancelPendingBarriers(_routineChannel);
      }
   }

   private async ValueTask ProcessItemAsync(TokenAuditWorkItem item, CancellationToken shutdownToken)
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
            var severity = !evt.Succeeded
               || evt.Action is TokenAuditAction.ApiKeyRevoked
                  or TokenAuditAction.TokenRevoked
                  or TokenAuditAction.TotpLockedOut
                  or TokenAuditAction.RecoveryCodeConsumed
               ? _options.SecuritySeverity
               : evt.Action is TokenAuditAction.ApiKeyCreated
                  or TokenAuditAction.ApiKeyRotated
                  or TokenAuditAction.TotpEnrolled
                  or TokenAuditAction.RecoveryCodesGenerated
                  or TokenAuditAction.PasswordRehashed
                  ? _options.MutationSeverity
                  : _options.RoutineSeverity;

            var scopeId = SanitizeIdentifierOrFallback(evt.TenantId, _options.DefaultScopeId);
            var actorId = SanitizeIdentifierOrFallback(evt.SubjectId, _options.DefaultActorId);
            var targetId = SanitizeOptionalIdentifier(evt.TokenId ?? evt.KeyId);
            var message = SanitizeAndTruncate(
               evt.Succeeded
                  ? $"Auth event '{evt.Action.ToFastString()}' ({evt.Format.ToFastString()}) succeeded."
                  : $"Auth event '{evt.Action.ToFastString()}' ({evt.Format.ToFastString()}) failed ({evt.ErrorCode.ToFastString()}).",
               MaxMessageLength);

            await _auditRecorder.RecordRawAsync(
               eventCode: eventCode,
               scopeType: _options.ScopeType,
               scopeId: scopeId,
               actorId: actorId,
               targetId: targetId,
               fields: (ref AuditExtraFieldsWriter fields) => WriteTokenFields(ref fields, in evt),
               message: message,
               severity: severity,
               category: _options.Category,
               ct: shutdownToken).ConfigureAwait(false);
         }
         else
         {
            var evt = item.PermissionEvent;
            var eventCode = evt.IsAllowed ? "auth.permission.allowed" : "auth.permission.denied";
            var severity = evt.IsAllowed ? _options.RoutineSeverity : _options.SecuritySeverity;
            var scopeId = SanitizeIdentifierOrFallback(evt.TenantId, _options.DefaultScopeId);
            var actorId = SanitizeIdentifierOrFallback(evt.SubjectId, _options.DefaultActorId);
            var targetId = SanitizeOptionalIdentifier(evt.Resource);
            var safeResource = targetId ?? "resource";
            var message = SanitizeAndTruncate(
               evt.IsAllowed
                  ? $"Permission check allowed on '{safeResource}'."
                  : $"Permission check denied ({evt.DenyReason.ToFastString()}) on '{safeResource}'.",
               MaxMessageLength);

            await _auditRecorder.RecordRawAsync(
               eventCode: eventCode,
               scopeType: _options.ScopeType,
               scopeId: scopeId,
               actorId: actorId,
               targetId: targetId,
               fields: (ref AuditExtraFieldsWriter fields) => WritePermissionFields(ref fields, in evt),
               message: message,
               severity: severity,
               category: _options.Category,
               ct: shutdownToken).ConfigureAwait(false);
         }

         Interlocked.Increment(ref _totalRecorded);
      }
      catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
      {
         throw;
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

   private static void CancelPendingBarriers(Channel<TokenAuditWorkItem> channel)
   {
      while (channel.Reader.TryRead(out var remaining))
      {
         remaining.FlushBarrier?.TrySetCanceled();
      }
   }

   private static void ValidateOptionString(string value, int maxLength, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);

      if (value.Length > maxLength)
      {
         throw new ArgumentException($"Audit option value exceeds maximum length of {maxLength} characters.", paramName);
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            throw new ArgumentException("Audit option value cannot contain control characters.", paramName);
         }
      }
   }

   private static string SanitizeIdentifierOrFallback(string? value, string fallback)
   {
      var sanitized = SanitizeOptionalIdentifier(value);
      return string.IsNullOrWhiteSpace(sanitized) ? fallback : sanitized;
   }

   private static string? SanitizeOptionalIdentifier(string? value)
   {
      if (string.IsNullOrWhiteSpace(value))
      {
         return null;
      }

      var sanitized = SanitizeAndTruncate(value, MaxIdentifierLength);
      return string.IsNullOrWhiteSpace(sanitized) ? null : sanitized;
   }

   private static string SanitizeAndTruncate(string value, int maxLength)
   {
      var needsSanitize = value.Length > maxLength;

      if (!needsSanitize)
      {
         for (var i = 0; i < value.Length; i++)
         {
            if (char.IsControl(value[i]) || char.IsSurrogate(value[i]))
            {
               needsSanitize = true;
               break;
            }
         }
      }

      if (!needsSanitize)
      {
         return value;
      }

      var sb = new StringBuilder(Math.Min(value.Length, maxLength));

      for (var i = 0; i < value.Length && sb.Length < maxLength; i++)
      {
         var ch = value[i];

         if (char.IsControl(ch))
         {
            continue;
         }

         if (char.IsHighSurrogate(ch))
         {
            if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
            {
               if (sb.Length + 2 > maxLength)
               {
                  break;
               }

               sb.Append(ch);
               sb.Append(value[++i]);
            }

            continue;
         }

         if (char.IsLowSurrogate(ch))
         {
            continue;
         }

         sb.Append(ch);
      }

      return sb.ToString();
   }

   private static void WriteTokenFields(ref AuditExtraFieldsWriter fields, in TokenAuditEvent evt)
   {
      fields.Add("action", evt.Action.ToFastString());
      fields.Add("format", evt.Format.ToFastString());
      fields.Add("succeeded", evt.Succeeded);
      fields.Add("occurredAtUtc", evt.TimestampUtc);

      if (!string.IsNullOrEmpty(evt.TokenId))
      {
         fields.Add("tokenId", SanitizeAndTruncate(evt.TokenId, MaxIdentifierLength));
      }

      if (!string.IsNullOrEmpty(evt.KeyId))
      {
         fields.Add("keyId", SanitizeAndTruncate(evt.KeyId, MaxIdentifierLength));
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
         fields.Add("action", SanitizeAndTruncate(evt.Action, MaxIdentifierLength));
      }

      if (!string.IsNullOrEmpty(evt.RequiredScopes))
      {
         fields.Add("requiredScopes", SanitizeAndTruncate(evt.RequiredScopes, MaxMessageLength));
      }

      if (!string.IsNullOrEmpty(evt.MissingScopes))
      {
         fields.Add("missingScopes", SanitizeAndTruncate(evt.MissingScopes, MaxMessageLength));
      }
   }
}
