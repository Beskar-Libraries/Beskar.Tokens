namespace Beskar.Permissions.EntityFrameworkCore.Stores;

internal sealed class DisposableAsyncGate : IDisposable
{
   private readonly Lock _stateLock = new();
   private readonly SemaphoreSlim _semaphore = new(1, 1);
   private readonly CancellationTokenSource _disposeCts = new();
   private int _activeUsers;
   private bool _disposed;
   private bool _resourcesDisposed;

   public void Enter(object owner)
   {
      BeginUse(owner);
      var acquired = false;

      try
      {
         _semaphore.Wait(_disposeCts.Token);

         if (IsDisposed)
         {
            _semaphore.Release();
            throw new ObjectDisposedException(owner.GetType().FullName);
         }

         acquired = true;
      }
      catch (OperationCanceledException) when (IsDisposed)
      {
         throw new ObjectDisposedException(owner.GetType().FullName);
      }
      finally
      {
         if (!acquired)
         {
            EndUse();
         }
      }
   }

   public async ValueTask EnterAsync(object owner, CancellationToken ct)
   {
      BeginUse(owner);
      var acquired = false;

      try
      {
         if (ct.CanBeCanceled)
         {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            await _semaphore.WaitAsync(linked.Token).ConfigureAwait(false);
         }
         else
         {
            await _semaphore.WaitAsync(_disposeCts.Token).ConfigureAwait(false);
         }

         if (IsDisposed)
         {
            _semaphore.Release();
            throw new ObjectDisposedException(owner.GetType().FullName);
         }

         acquired = true;
      }
      catch (OperationCanceledException) when (!ct.IsCancellationRequested && IsDisposed)
      {
         throw new ObjectDisposedException(owner.GetType().FullName);
      }
      finally
      {
         if (!acquired)
         {
            EndUse();
         }
      }
   }

   public void Exit()
   {
      _semaphore.Release();
      EndUse();
   }

   public void Dispose()
   {
      lock (_stateLock)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;
         _activeUsers++;
      }

      try
      {
         _disposeCts.Cancel();
      }
      finally
      {
         EndUse();
      }
   }

   private bool IsDisposed
   {
      get
      {
         lock (_stateLock)
         {
            return _disposed;
         }
      }
   }

   private void BeginUse(object owner)
   {
      lock (_stateLock)
      {
         ObjectDisposedException.ThrowIf(_disposed, owner);
         _activeUsers++;
      }
   }

   private void EndUse()
   {
      var shouldDispose = false;

      lock (_stateLock)
      {
         _activeUsers--;

         if (_disposed && _activeUsers == 0 && !_resourcesDisposed)
         {
            _resourcesDisposed = true;
            shouldDispose = true;
         }
      }

      if (shouldDispose)
      {
         _semaphore.Dispose();
         _disposeCts.Dispose();
      }
   }
}
