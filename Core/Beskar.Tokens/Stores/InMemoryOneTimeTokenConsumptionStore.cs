using System.Collections.Concurrent;
using Beskar.Tokens.Contracts.Interfaces;

namespace Beskar.Tokens.Stores;

/// <summary>
/// Thread-safe, strictly memory-bounded atomic consumption store for single-use and N-use one-time action tokens.
/// Uses lock-serialized mutation and a fail-closed active-eviction watermark so concurrent double-submits never race
/// and capacity saturation never fails open.
/// </summary>
public sealed class InMemoryOneTimeTokenConsumptionStore : IOneTimeTokenConsumptionStore
{
   private readonly ConcurrentDictionary<string, ConsumptionEntry> _entries = new(StringComparer.Ordinal);
   private readonly Lock _gate = new();
   private readonly TimeProvider _timeProvider;
   private readonly int _maxEntries;
   private readonly bool _failClosedOnActiveEviction;
   private long _activeEvictionWatermarkTicks;
   private long _evictedActiveCount;

   /// <summary>Initializes a new <see cref="InMemoryOneTimeTokenConsumptionStore"/>.</summary>
   public InMemoryOneTimeTokenConsumptionStore(
      TimeProvider? timeProvider = null,
      int maxEntries = 100_000,
      bool failClosedOnActiveEviction = true)
   {
      _timeProvider = timeProvider ?? TimeProvider.System;
      _maxEntries = Math.Max(64, maxEntries);
      _failClosedOnActiveEviction = failClosedOnActiveEviction;
   }

   /// <summary>Gets the number of tracked consumed token identifiers.</summary>
   public int Count => _entries.Count;

   /// <summary>Gets the count of unexpired entries evicted due to reaching capacity.</summary>
   public long EvictedActiveCount => Volatile.Read(ref _evictedActiveCount);

   /// <inheritdoc />
   public bool TryConsume(string tokenId, int maxUses, DateTimeOffset expiresAtUtc)
   {
      if (string.IsNullOrWhiteSpace(tokenId) || maxUses <= 0)
      {
         return false;
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var expTicks = expiresAtUtc.UtcTicks;

      if (expTicks <= nowTicks)
      {
         return false;
      }

      lock (_gate)
      {
         if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
         {
            return false;
         }

         if (_entries.TryGetValue(tokenId, out var existing))
         {
            if (existing.ExpiresAtTicks <= nowTicks)
            {
               existing.Uses = 1;
               existing.ExpiresAtTicks = expTicks;
               return true;
            }

            if (existing.Uses >= maxUses)
            {
               return false;
            }

            existing.Uses++;
            existing.ExpiresAtTicks = Math.Max(existing.ExpiresAtTicks, expTicks);
            return true;
         }

         if (_entries.Count >= _maxEntries)
         {
            PruneOrEvictUnderLock(nowTicks);

            if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
            {
               return false;
            }
         }

         _entries[tokenId] = new ConsumptionEntry(1, expTicks);
         return true;
      }
   }

   /// <inheritdoc />
   public bool IsExhausted(string tokenId, int maxUses)
   {
      if (string.IsNullOrWhiteSpace(tokenId) || maxUses <= 0)
      {
         return true;
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      lock (_gate)
      {
         if (_failClosedOnActiveEviction && nowTicks < _activeEvictionWatermarkTicks)
         {
            return true;
         }

         if (!_entries.TryGetValue(tokenId, out var entry))
         {
            return false;
         }

         if (entry.ExpiresAtTicks <= nowTicks)
         {
            _entries.TryRemove(tokenId, out _);
            return false;
         }

         return entry.Uses >= maxUses;
      }
   }

   private void PruneOrEvictUnderLock(long nowTicks)
   {
      foreach (var pair in _entries)
      {
         if (pair.Value.ExpiresAtTicks <= nowTicks)
         {
            _entries.TryRemove(pair.Key, out _);
         }
      }

      if (_entries.Count < _maxEntries)
      {
         return;
      }

      var target = Math.Max(1, _maxEntries / 8);
      var snapshot = new List<KeyValuePair<string, ConsumptionEntry>>(_entries.Count);

      foreach (var pair in _entries)
      {
         snapshot.Add(pair);
      }

      snapshot.Sort(static (a, b) => a.Value.ExpiresAtTicks.CompareTo(b.Value.ExpiresAtTicks));

      var evicted = 0;

      for (var i = 0; i < snapshot.Count && evicted < target; i++)
      {
         if (_entries.TryRemove(snapshot[i].Key, out var entry))
         {
            evicted++;

            if (entry.ExpiresAtTicks > nowTicks)
            {
               Interlocked.Increment(ref _evictedActiveCount);

               if (entry.ExpiresAtTicks > _activeEvictionWatermarkTicks)
               {
                  _activeEvictionWatermarkTicks = entry.ExpiresAtTicks;
               }
            }
         }
      }
   }

   private sealed class ConsumptionEntry(int uses, long expiresAtTicks)
   {
      public int Uses { get; set; } = uses;

      public long ExpiresAtTicks { get; set; } = expiresAtTicks;
   }
}
