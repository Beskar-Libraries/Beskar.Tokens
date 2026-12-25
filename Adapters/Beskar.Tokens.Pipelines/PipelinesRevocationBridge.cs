using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Mqtt.Revocation;
using Beskar.Tokens.Contracts.Interfaces;

namespace Beskar.Tokens.Pipelines;

/// <summary>
/// Bridges <c>Beskar.Tokens</c> <see cref="ITokenRevocationProvider"/> directly onto <c>Beskar.Pipelines</c>
/// <see cref="ITokenRevocationStore"/> and <see cref="MqttTokenRevocationSync"/> for instant cluster-wide revocation
/// across API keys, JWTs, PASETO tokens, and one-time action tokens.
/// </summary>
public sealed class PipelinesRevocationBridge : ITokenRevocationProvider
{
   private readonly ITokenRevocationStore _revocationStore;
   private readonly MqttTokenRevocationSync? _mqttSync;

   /// <summary>Initializes a new <see cref="PipelinesRevocationBridge"/>.</summary>
   public PipelinesRevocationBridge(ITokenRevocationStore revocationStore)
   {
      ArgumentNullException.ThrowIfNull(revocationStore);
      _revocationStore = revocationStore;
      _mqttSync = revocationStore as MqttTokenRevocationSync;
   }

   /// <summary>Gets whether the underlying store supports MQTT v5.0 cluster-wide revocation broadcasting.</summary>
   public bool IsClusterSynced => _mqttSync is not null;

   /// <inheritdoc />
   public bool IsRevoked(ReadOnlySpan<char> tokenId)
      => !tokenId.IsEmpty && _revocationStore.IsRevoked(new string(tokenId));

   /// <inheritdoc />
   public void Revoke(string tokenId, DateTimeOffset expiresAtUtc)
   {
      if (string.IsNullOrWhiteSpace(tokenId))
      {
         return;
      }

      _revocationStore.Revoke(tokenId, expiresAtUtc);
   }

   /// <summary>
   /// Revokes <paramref name="tokenId"/> locally and awaits broker confirmation when backed by <see cref="MqttTokenRevocationSync"/>.
   /// </summary>
   public ValueTask RevokeAndBroadcastAsync(
      string tokenId,
      DateTimeOffset expiresAtUtc,
      CancellationToken ct = default)
   {
      if (string.IsNullOrWhiteSpace(tokenId))
      {
         return ValueTask.CompletedTask;
      }

      if (_mqttSync is not null)
      {
         return _mqttSync.RevokeAndPublishAsync(tokenId, expiresAtUtc, ct);
      }

      _revocationStore.Revoke(tokenId, expiresAtUtc);
      return ValueTask.CompletedTask;
   }

   /// <summary>Deterministically flushes pending background MQTT revocation broadcasts when backed by <see cref="MqttTokenRevocationSync"/>.</summary>
   public ValueTask FlushAsync(CancellationToken ct = default)
      => _mqttSync?.FlushAsync(ct) ?? ValueTask.CompletedTask;
}
