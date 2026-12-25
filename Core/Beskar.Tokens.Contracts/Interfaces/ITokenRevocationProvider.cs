namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Pluggable revocation lookup tracking invalidated JWT IDs (<c>jti</c>), PASETO IDs, API key IDs, and action token IDs.
/// Bridges directly to <c>Beskar.Pipelines.Mqtt.Revocation.MqttTokenRevocationSync</c> via <c>Beskar.Tokens.Pipelines</c>.
/// </summary>
public interface ITokenRevocationProvider
{
   /// <summary>Returns <see langword="true"/> when <paramref name="tokenId"/> has been revoked.</summary>
   public bool IsRevoked(ReadOnlySpan<char> tokenId);

   /// <summary>Revokes <paramref name="tokenId"/> until <paramref name="expiresAtUtc"/>.</summary>
   public void Revoke(string tokenId, DateTimeOffset expiresAtUtc);
}
