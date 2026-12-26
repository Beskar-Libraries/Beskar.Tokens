using System.Collections.Concurrent;

namespace Beskar.Tokens.Tests.Fixtures;

public sealed class SingleThreadSynchronizationContext : SynchronizationContext
{
   private readonly BlockingCollection<(SendOrPostCallback Callback, object? State)> _queue = [];

   public override void Post(SendOrPostCallback d, object? state)
      => _queue.Add((d, state));

   public override void Send(SendOrPostCallback d, object? state)
      => throw new NotSupportedException();

   public void RunOnDedicatedThread(Action action, TimeSpan timeout)
   {
      Exception? captured = null;
      using var done = new ManualResetEventSlim(false);

      var thread = new Thread(() =>
      {
         SetSynchronizationContext(this);

         try
         {
            action();
         }
         catch (Exception ex)
         {
            captured = ex;
         }
         finally
         {
            _queue.CompleteAdding();
            done.Set();
         }
      })
      {
         IsBackground = true
      };

      thread.Start();

      if (!done.Wait(timeout))
      {
         throw new TimeoutException("Action deadlocked on single-threaded SynchronizationContext.");
      }

      if (captured is not null)
      {
         throw new InvalidOperationException("Action threw on SynchronizationContext thread.", captured);
      }
   }
}
