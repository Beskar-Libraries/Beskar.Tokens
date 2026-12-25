# Beskar.Secrets Adapter (`Beskar.Tokens.Secrets`)

`Beskar.Tokens.Secrets` connects `Beskar.Tokens` to `Beskar.Secrets` key rings (`IKeyRing` and `AsymmetricSigningKeyRing`) for zero-downtime key rotation, versioned key identifiers (`<keyName>:v<version>`), and fail-closed version revocation.

## Dependency Injection Extensions

```csharp
using Beskar.Secrets.Contracts.Enums;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Secrets.DependencyInjection;

builder.Services.AddBeskarTokens(
   apiKeyOptions: new ApiKeyOptions { AutoRehashOnPepperRotation = true },
   passwordHasherOptions: PasswordHasherOptions.OwaspInteractive);

builder.Services.UseBeskarSecretsSymmetricKeys("tokens-sym", KeyPurpose.SymmetricSigning);
builder.Services.UseBeskarSecretsAsymmetricKeys("tokens-ec");
builder.Services.UseBeskarSecretsPasswordPepper("tokens-pepper", KeyPurpose.SymmetricSigning);
```

## Registered Providers

| Provider | Backs | Key Ring Source |
| :--- | :--- | :--- |
| `SecretsSymmetricTokenKeyProvider` | JWT `HS*`, PASETO `v3/v4.local`, API key HMAC pepper, Action tokens (`AES-256-GCM`) | `IKeyRing` |
| `SecretsAsymmetricTokenKeyProvider` | JWT `ES*`/`RS*`/`PS*`, PASETO `v3.public`, JWKS export | `AsymmetricSigningKeyRing` |
| `SecretsPasswordPepperProvider` | RFC 9106 `Argon2id` server-side password peppering | `IKeyRing` |

## Zero-Downtime Rotation & Version Revocation

1. **Rotate**: Call `keyRing.RotateKey("tokens-sym")`, `keyRing.RotateKey("tokens-pepper")`, or `asymRing.RotateKey("tokens-ec")`.
   - New credentials are immediately issued under `v2`.
   - Existing `v1` JWTs, PASETO tokens, action tokens, API keys, and `Argon2id` hashes continue verifying seamlessly via their embedded key IDs (`<name>:v1`).
   - API keys with `AutoRehashOnPepperRotation = true` automatically rehash onto `v2` on next use; `Argon2id` hashes return `NeedsRehash = true` so login handlers upgrade them to `v2`.
   - `ExportJwksJson()` publishes both active (`v2`) and retired non-revoked (`v1`) public keys.
2. **Revoke**: Call `keyRing.RevokeKey("tokens-sym", version: 1)` / `asymRing.RevokeKey("tokens-ec", version: 1)`.
   - Any credential referencing a revoked version fails closed immediately with `TokenErrorCode.KeyRevoked`.
   - Revoked public keys are removed from JWKS output automatically.
