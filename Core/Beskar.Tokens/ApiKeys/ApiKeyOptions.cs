namespace Beskar.Tokens.ApiKeys;

/// <summary>
/// Configuration options for <see cref="ApiKeyService"/> prefixed API key issuance and validation.
/// </summary>
public sealed class ApiKeyOptions
{
   /// <summary>Gets or sets the default key prefix (defaults to <c>"bsk"</c>).</summary>
   public string DefaultPrefix { get; init; } = "bsk";

   /// <summary>Gets or sets the length of the Base62 public lookup ID segment (defaults to 12 characters).</summary>
   public int PublicIdLength { get; init; } = 12;

   /// <summary>Gets or sets the length of the Base62 secret segment (defaults to 32 characters, ~190 bits of entropy).</summary>
   public int SecretLength { get; init; } = 32;

   /// <summary>Gets or sets the minimum interval between persisted <c>LastUsedAtUtc</c> updates (defaults to 1 minute).</summary>
   public TimeSpan LastUsedUpdateInterval { get; init; } = TimeSpan.FromMinutes(1);

   /// <summary>Gets or sets the default revocation TTL applied when revoking an API key with no explicit expiry (defaults to 365 days).</summary>
   public TimeSpan DefaultRevocationLifetime { get; init; } = TimeSpan.FromDays(365);

   /// <summary>Gets or sets the maximum accepted API key length (defaults to 256 characters).</summary>
   public int MaxKeyLength { get; init; } = 256;

   /// <summary>
   /// Gets or sets whether validating an active API key whose pepper key has been rotated automatically
   /// rehashes its stored digest under the active pepper key without changing the caller's plaintext key.
   /// </summary>
   public bool AutoRehashOnPepperRotation { get; init; }
}
