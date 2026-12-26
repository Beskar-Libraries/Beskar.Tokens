using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class OrderedBlockingAuditSink : IAuditSink
{
   private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private readonly Lock _gate = new();
   private readonly List<string> _eventCodes = [];
   private int _blockedOnce;

   public Task WaitUntilEnteredAsync(TimeSpan timeout)
      => _entered.Task.WaitAsync(timeout);

   public void Release()
      => _release.TrySetResult();

   public string[] SnapshotEventCodes()
   {
      lock (_gate)
      {
         return [.. _eventCodes];
      }
   }

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      if (Interlocked.Exchange(ref _blockedOnce, 1) == 0)
      {
         _entered.TrySetResult();
         await _release.Task.WaitAsync(ct).ConfigureAwait(false);
      }

      lock (_gate)
      {
         _eventCodes.Add(record.EventCode);
      }
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      if (Interlocked.Exchange(ref _blockedOnce, 1) == 0)
      {
         _entered.TrySetResult();
         await _release.Task.WaitAsync(ct).ConfigureAwait(false);
      }

      lock (_gate)
      {
         for (var i = 0; i < records.Count; i++)
         {
            _eventCodes.Add(records[i].EventCode);
         }
      }
   }
}
