using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class NonCancellableBlockingAuditSink : IAuditSink
{
   private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private readonly TaskCompletionSource _exited = new(TaskCreationOptions.RunContinuationsAsynchronously);

   public Task WaitUntilEnteredAsync(TimeSpan timeout)
      => _entered.Task.WaitAsync(timeout);

   public Task WaitUntilExitedAsync(TimeSpan timeout)
      => _exited.Task.WaitAsync(timeout);

   public void Release()
      => _release.TrySetResult();

   public async ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      _entered.TrySetResult();

      try
      {
         await _release.Task.ConfigureAwait(false);
      }
      finally
      {
         _exited.TrySetResult();
      }
   }

   public async ValueTask WriteBatchAsync(IReadOnlyList<AuditRecord> records, CancellationToken ct = default)
   {
      _entered.TrySetResult();

      try
      {
         await _release.Task.ConfigureAwait(false);
      }
      finally
      {
         _exited.TrySetResult();
      }
   }
}
