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
   /// <summary>Gets the default clock-skew grace window added to revoked token expirations.</summary>
   public static TimeSpan DefaultClockSkewGrace { get; } = TimeSpan.FromSeconds(30);

   private readonly ITokenRevocationStore _revocationStore;
   private readonly MqttTokenRevocationSync? _mqttSync;
   private readonly TimeSpan _clockSkewGrace;

   /// <summary>Initializes a new <see cref="PipelinesRevocationBridge"/>.</summary>
   public PipelinesRevocationBridge(
      ITokenRevocationStore revocationStore,
      TimeSpan? clockSkewGrace = null)
   {
      ArgumentNullException.ThrowIfNull(revocationStore);

      var resolvedGrace = clockSkewGrace ?? DefaultClockSkewGrace;

      if (resolvedGrace < TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(clockSkewGrace), "Clock skew grace cannot be negative.");
      }

      _revocationStore = revocationStore;
      _mqttSync = revocationStore as MqttTokenRevocationSync;
      _clockSkewGrace = resolvedGrace;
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

      var effectiveExpiry = ApplyClockSkewGrace(expiresAtUtc);
      _revocationStore.Revoke(tokenId, effectiveExpiry);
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

      var effectiveExpiry = ApplyClockSkewGrace(expiresAtUtc);

      if (_mqttSync is not null)
      {
         return _mqttSync.RevokeAndPublishAsync(tokenId, effectiveExpiry, ct);
      }

      _revocationStore.Revoke(tokenId, effectiveExpiry);
      return ValueTask.CompletedTask;
   }

   /// <summary>Deterministically flushes pending background MQTT revocation broadcasts when backed by <see cref="MqttTokenRevocationSync"/>.</summary>
   public ValueTask FlushAsync(CancellationToken ct = default)
      => _mqttSync?.FlushAsync(ct) ?? ValueTask.CompletedTask;

   private DateTimeOffset ApplyClockSkewGrace(DateTimeOffset expiresAtUtc)
   {
      var utc = expiresAtUtc.ToUniversalTime();
      var remainderTicks = utc.UtcTicks % TimeSpan.TicksPerSecond;

      if (remainderTicks > 0)
      {
         var ceilDelta = TimeSpan.FromTicks(TimeSpan.TicksPerSecond - remainderTicks);
         utc = ceilDelta > DateTimeOffset.MaxValue - utc
            ? DateTimeOffset.MaxValue
            : utc.Add(ceilDelta);
      }

      if (_clockSkewGrace == TimeSpan.Zero)
      {
         return utc;
      }

      return _clockSkewGrace > DateTimeOffset.MaxValue - utc
         ? DateTimeOffset.MaxValue
         : utc.Add(_clockSkewGrace);
   }
}
