namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Thread-safe, atomic single-use / bounded-use consumption tracker for one-time action and magic-link tokens.
/// </summary>
public interface IOneTimeTokenConsumptionStore
{
   /// <summary>Atomically increments the consumption count for <paramref name="tokenId"/> if below <paramref name="maxUses"/>. Returns <see langword="false"/> if already exhausted.</summary>
   public bool TryConsume(string tokenId, int maxUses, DateTimeOffset expiresAtUtc);

   /// <summary>Returns <see langword="true"/> when <paramref name="tokenId"/> has already reached <paramref name="maxUses"/>.</summary>
   public bool IsExhausted(string tokenId, int maxUses);
}
