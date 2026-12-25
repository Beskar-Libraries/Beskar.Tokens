namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Result of issuing a signed or encrypted one-time action token.
/// </summary>
public readonly record struct IssuedActionToken(
   string Token,
   ActionTokenPayload Payload);
