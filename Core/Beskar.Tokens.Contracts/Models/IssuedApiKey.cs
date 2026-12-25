namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Result of creating or rotating an API key. <see cref="PlaintextKey"/> is returned once and never persisted.
/// </summary>
/// <param name="PlaintextKey">The full prefixed API key string to display once to the caller.</param>
/// <param name="Record">The storage-safe hashed record persisted in the key store.</param>
public readonly record struct IssuedApiKey(string PlaintextKey, ApiKeyRecord Record);
