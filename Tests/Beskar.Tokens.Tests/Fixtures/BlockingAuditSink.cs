using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class BlockingAuditSink : IAuditSink
{
   private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);

   public Task WaitUntilEnteredAsync(TimeSpan timeout)
      => _entered.Task.WaitAsync(timeout);

   public void Release()
      => _release.TrySetResult();

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      _entered.TrySetResult();
      await _release.Task.WaitAsync(ct).ConfigureAwait(false);
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      _entered.TrySetResult();
      await _release.Task.WaitAsync(ct).ConfigureAwait(false);
   }
}
