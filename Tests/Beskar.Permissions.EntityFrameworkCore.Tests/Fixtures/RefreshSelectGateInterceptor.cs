using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

internal sealed class RefreshSelectGateInterceptor : DbCommandInterceptor
{
   private readonly TaskCompletionSource _selectCompleted = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
   private int _armed;

   public void Arm()
      => Volatile.Write(ref _armed, 1);

   public Task WaitForRefreshSelectAsync()
      => _selectCompleted.Task.WaitAsync(TimeSpan.FromSeconds(5));

   public void ReleaseRefresh()
      => _release.TrySetResult();

   public override async ValueTask<InterceptionResult> DataReaderClosingAsync(
      DbCommand command,
      DataReaderClosingEventData eventData,
      InterceptionResult result)
   {
      var sql = command.CommandText;

      if (Volatile.Read(ref _armed) != 0
         && sql.Contains("PermissionRole", StringComparison.OrdinalIgnoreCase)
         && sql.Contains("SELECT", StringComparison.OrdinalIgnoreCase)
         && Interlocked.Exchange(ref _armed, 0) == 1)
      {
         _selectCompleted.TrySetResult();

         try
         {
            await _release.Task.WaitAsync(TimeSpan.FromMilliseconds(50)).ConfigureAwait(false);
         }
         catch (TimeoutException)
         {
         }
      }

      return result;
   }
}
