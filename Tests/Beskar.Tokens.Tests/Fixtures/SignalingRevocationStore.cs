using System.Collections.Concurrent;
using Beskar.Pipelines.Auth;
using Beskar.Pipelines.Contracts.Interfaces;

namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class SignalingRevocationStore(TimeProvider timeProvider) : ITokenRevocationStore
{
   private readonly InMemoryTokenRevocationStore _inner = new(timeProvider);
   private readonly ConcurrentDictionary<string, TaskCompletionSource> _waiters = new(StringComparer.Ordinal);

   public void Revoke(string tokenId, DateTimeOffset expiresAtUtc)
   {
      _inner.Revoke(tokenId, expiresAtUtc);

      if (_waiters.TryGetValue(tokenId, out var tcs))
      {
         tcs.TrySetResult();
      }
   }

   public bool IsRevoked(string tokenId)
      => _inner.IsRevoked(tokenId);

   public async Task WaitForRevokedAsync(string tokenId, TimeSpan timeout)
   {
      if (_inner.IsRevoked(tokenId))
      {
         return;
      }

      var tcs = _waiters.GetOrAdd(tokenId, static _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

      if (_inner.IsRevoked(tokenId))
      {
         return;
      }

      await tcs.Task.WaitAsync(timeout).ConfigureAwait(false);
   }
}
