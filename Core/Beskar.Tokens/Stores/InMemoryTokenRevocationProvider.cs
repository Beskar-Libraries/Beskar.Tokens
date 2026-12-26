using System.Collections.Concurrent;
using Beskar.Tokens.Contracts.Interfaces;

namespace Beskar.Tokens.Stores;

/// <summary>
/// Thread-safe, strictly memory-bounded revocation store with tick-precision expiry and fail-closed active-eviction watermark protection.
/// </summary>
public sealed class InMemoryTokenRevocationProvider : ITokenRevocationProvider
{
   private static readonly TimeSpan DefaultClockSkewGrace = TimeSpan.FromSeconds(30);

   private readonly ConcurrentDictionary<string, long> _revokedTicks = new(StringComparer.Ordinal);
   private readonly Lock _pruneLock = new();
   private readonly TimeProvider _timeProvider;
   private readonly int _maxEntries;
   private readonly int _pruneThreshold;
   private readonly bool _failClosedOnActiveEviction;
   private readonly long _clockSkewGraceTicks;

   private int _opsSincePrune;
   private int _pruning;
   private int _hasEntries;
   private long _evictedActiveCount;
   private long _activeEvictionWatermarkTicks;

   /// <summary>Initializes a new <see cref="InMemoryTokenRevocationProvider"/>.</summary>
   public InMemoryTokenRevocationProvider(
      TimeProvider? timeProvider = null,
      int maxEntries = 100_000,
      int pruneThreshold = 1024,
      bool failClosedOnActiveEviction = true,
      TimeSpan? clockSkewGrace = null)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _maxEntries = Math.Max(64, maxEntries);
      _pruneThreshold = Math.Max(64, pruneThreshold);
      _failClosedOnActiveEviction = failClosedOnActiveEviction;
      var effectiveGrace = clockSkewGrace ?? DefaultClockSkewGrace;
      _clockSkewGraceTicks = effectiveGrace > TimeSpan.Zero ? effectiveGrace.Ticks : 0L;
   }

   /// <summary>Gets the current approximate number of tracked revoked token identifiers.</summary>
   public int Count => _revokedTicks.Count;

   /// <summary>Gets the total number of unexpired revocations evicted due to hitting capacity.</summary>
   public long EvictedActiveCount => Volatile.Read(ref _evictedActiveCount);

   /// <summary>Gets the fail-closed active eviction watermark timestamp when engaged, or <see langword="null"/> otherwise.</summary>
   public DateTimeOffset? ActiveEvictionWatermarkUtc
   {
      get
      {
         var ticks = Volatile.Read(ref _activeEvictionWatermarkTicks);
         return ticks > 0 ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
      }
   }

   /// <inheritdoc />
   public void Revoke(string tokenId, DateTimeOffset expiresAtUtc)
   {
      if (string.IsNullOrWhiteSpace(tokenId))
      {
         return;
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var rawExpTicks = expiresAtUtc.UtcTicks;
      var expTicks = _clockSkewGraceTicks > 0 && rawExpTicks > DateTimeOffset.MaxValue.UtcTicks - _clockSkewGraceTicks
         ? DateTimeOffset.MaxValue.UtcTicks
         : rawExpTicks + _clockSkewGraceTicks;

      if (expTicks <= nowTicks)
      {
         return;
      }

      if (_revokedTicks.Count >= _maxEntries && !_revokedTicks.ContainsKey(tokenId))
      {
         PruneOrEvict(nowTicks);
      }

      Volatile.Write(ref _hasEntries, 1);

      _revokedTicks.AddOrUpdate(
         tokenId,
         static (_, nextExp) => nextExp,
         static (_, existing, nextExp) => existing >= nextExp ? existing : nextExp,
         expTicks);

      if (Interlocked.Increment(ref _opsSincePrune) >= _pruneThreshold)
      {
         Interlocked.Exchange(ref _opsSincePrune, 0);
         TryPruneExpired(nowTicks);
      }
   }

   /// <inheritdoc />
   public bool IsRevoked(ReadOnlySpan<char> tokenId)
   {
      if (tokenId.IsEmpty)
      {
         return false;
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      if (_failClosedOnActiveEviction)
      {
         var watermark = Volatile.Read(ref _activeEvictionWatermarkTicks);

         if (watermark > 0)
         {
            if (nowTicks < watermark)
            {
               return true;
            }

            Interlocked.CompareExchange(ref _activeEvictionWatermarkTicks, 0, watermark);
         }
      }

      if (Volatile.Read(ref _hasEntries) != 0)
      {
         var lookup = _revokedTicks.GetAlternateLookup<ReadOnlySpan<char>>();

         if (lookup.TryGetValue(tokenId, out var expTicks))
         {
            if (expTicks <= nowTicks)
            {
               _revokedTicks.TryRemove(new KeyValuePair<string, long>(new string(tokenId), expTicks));
               return false;
            }

            return true;
         }
      }

      if (_failClosedOnActiveEviction)
      {
         Interlocked.MemoryBarrier();
         var postMissWatermark = Volatile.Read(ref _activeEvictionWatermarkTicks);

         if (postMissWatermark > 0 && nowTicks < postMissWatermark)
         {
            return true;
         }
      }

      return false;
   }

   private void TryPruneExpired(long nowTicks)
   {
      if (Interlocked.CompareExchange(ref _pruning, 1, 0) != 0)
      {
         return;
      }

      try
      {
         PruneExpiredCore(nowTicks);
      }
      finally
      {
         Volatile.Write(ref _pruning, 0);
      }
   }

   private void PruneOrEvict(long nowTicks)
   {
      lock (_pruneLock)
      {
         if (_revokedTicks.Count < _maxEntries)
         {
            return;
         }

         PruneExpiredCore(nowTicks);

         if (_revokedTicks.Count < _maxEntries)
         {
            return;
         }

         var overshoot = Math.Max(0, _revokedTicks.Count - _maxEntries + 1);
         var targetEvictions = Math.Max(overshoot, Math.Max(1, _maxEntries / 8));
         var snapshot = new List<KeyValuePair<string, long>>(_revokedTicks.Count);

         foreach (var pair in _revokedTicks)
         {
            snapshot.Add(pair);
         }

         snapshot.Sort(static (a, b) => a.Value.CompareTo(b.Value));

         var evicted = 0;

         for (var i = 0; i < snapshot.Count && evicted < targetEvictions; i++)
         {
            if (snapshot[i].Value > nowTicks)
            {
               AdvanceWatermark(snapshot[i].Value);
            }

            if (_revokedTicks.TryRemove(snapshot[i]))
            {
               evicted++;

               if (snapshot[i].Value > nowTicks)
               {
                  Interlocked.Increment(ref _evictedActiveCount);
               }
            }
         }
      }
   }

   private void AdvanceWatermark(long evictedExpiresAtTicks)
   {
      while (true)
      {
         var current = Volatile.Read(ref _activeEvictionWatermarkTicks);

         if (evictedExpiresAtTicks <= current)
         {
            return;
         }

         if (Interlocked.CompareExchange(ref _activeEvictionWatermarkTicks, evictedExpiresAtTicks, current) == current)
         {
            return;
         }
      }
   }

   private void PruneExpiredCore(long nowTicks)
   {
      foreach (var pair in _revokedTicks)
      {
         if (pair.Value <= nowTicks)
         {
            _revokedTicks.TryRemove(pair);
         }
      }
   }
}
