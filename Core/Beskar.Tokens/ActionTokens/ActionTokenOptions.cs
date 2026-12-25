namespace Beskar.Tokens.ActionTokens;

/// <summary>
/// Configuration options for <see cref="ActionTokenService"/> signed and encrypted one-time action tokens.
/// </summary>
public sealed class ActionTokenOptions
{
   /// <summary>Gets or sets the token prefix (defaults to <c>"bsk_act"</c>).</summary>
   public string Prefix { get; init; } = "bsk_act";

   /// <summary>Gets or sets the maximum accepted encoded token length (defaults to 8,192 characters).</summary>
   public int MaxTokenLength { get; init; } = 8192;

   /// <summary>Gets or sets the maximum permitted action token lifetime (defaults to 7 days).</summary>
   public TimeSpan MaxLifetime { get; init; } = TimeSpan.FromDays(7);
}
