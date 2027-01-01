# Tokens, API Keys, JWT, PASETO, TOTP & Action Tokens

`Beskar.Tokens` implements span-first credential parsing, issuance, cryptographic verification, and revocation on `.NET 11` without reflection.

## Dependency Injection Setup

Register core services with `AddBeskarTokens(...)`:

```csharp
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;

builder.Services.AddBeskarTokens(
   apiKeyOptions: new ApiKeyOptions { AutoRehashOnPepperRotation = true },
   totpOptions: new TotpOptions { MaxFailedAttempts = 5, LockoutDuration = TimeSpan.FromMinutes(15) },
   actionTokenOptions: new ActionTokenOptions { DefaultLifetime = TimeSpan.FromMinutes(15) },
   passwordHasherOptions: PasswordHasherOptions.OwaspInteractive);
```

When supplying an `InMemorySymmetricTokenKeyProvider` or `InMemoryPasswordPepperProvider` template, `AddBeskarTokens` clones key material per `ServiceProvider` build so disposing one container never zeroes another container's keys.

## Prefixed API Keys (`IApiKeyService` / `ApiKeyService`)

API keys follow the format `<prefix>_<env>_<publicId>_<secret><crc32>` (for example `bsk_live_<12-char-id>_<secret><crc>`).

- **Fast fail-closed pre-check**: `ApiKeyParser.TryParse(ReadOnlySpan<char>, ...)` validates prefix, environment segment, character classes, and the trailing CRC-32 checksum in `~148 ns` (`0 B`) before touching storage.
- **Constant-time verification**: Stored secrets are keyed HMAC-SHA256 digests verified with `CryptographicOperations.FixedTimeEquals`.
- **Rotation grace periods**: `RotateAsync(publicId, gracePeriod)` issues a successor key while optionally keeping the prior key valid during a bounded grace window (`IsInRotationGracePeriod = true`).
- **Auto-rehash on pepper rotation**: With `ApiKeyOptions.AutoRehashOnPepperRotation = true`, keys validated under a retired pepper version are transparently rehashed to the active pepper key.
- **Policy enforcement**: Built-in CIDR allow-lists (`AllowedCidrs`), required scopes, compact permission mask ceilings (`PermissionMask`), expiration, and `ITokenRevocationProvider` checks.

## Span-Based JWT (`IJwtTokenService` / `JwtTokenService`)

Supports symmetric, classical asymmetric, and post-quantum FIPS 204 signing algorithms:

| Algorithm | Key Type | Notes |
| :--- | :--- | :--- |
| `HS256`, `HS384`, `HS512` | `ISymmetricTokenKeyProvider` | HMAC-SHA256/384/512 |
| `ES256`, `ES384`, `ES512` | `IAsymmetricTokenKeyProvider` | ECDSA P-256 / P-384 / P-521 (IEEE P1363 wire format) |
| `RS256`, `RS384`, `RS512` | `IAsymmetricTokenKeyProvider` | RSA PKCS#1 v1.5 |
| `PS256`, `PS384`, `PS512` | `IAsymmetricTokenKeyProvider` | RSA-PSS |
| `EdDSA` | `IAsymmetricTokenKeyProvider` | Pure managed Ed25519 (`IEd25519Provider`) |
| `MLDsa44`, `MLDsa65`, `MLDsa87` | `IAsymmetricTokenKeyProvider` | FIPS 204 post-quantum ML-DSA (`MLDsa.IsSupported`) |

### Fail-Closed Validation Rules

`JwtValidationOptions` enforces:
- Explicit `AllowedAlgorithms` allow-list (`alg=none` and algorithm confusion are unconditionally rejected).
- Strict canonical unpadded Base64Url decoding and maximum token length (`MaxTokenLength = 16_384`).
- `ExpectedIssuer`, `ExpectedAudience`, `ExpectedSubject`, `RequiredType`, `RequiredScopes`, `RequireExpiration` (default `true`), `RequireTokenId`, `RequireKeyId`, `ClockSkew`, `MinIssuedAtUtc`, and `CheckRevocation`.
- `InMemoryAsymmetricTokenKeyProvider` bounds keyless verification fallback to `DefaultMaxKeylessFallbackKeys` (`16`, configurable down to `0` to require `kid` unconditionally) so large multi-key rings cannot be abused for keyless CPU amplification.
- `ExportJwksJson()` emits RFC 7517 JWKS (`EC`, `RSA`, `OKP` for Ed25519, and `AKP` for `ML-DSA-44`/`65`/`87`) containing active and non-revoked retired verification keys.

## PASETO v3 & v4 (`IPasetoTokenService` / `PasetoTokenService`)

Implements spec-compliant PASETO tokens with Pre-Authentication Encoding (PAE), optional public footers, and authenticated `ImplicitAssertion`:

- `v4.local`: XChaCha20 + keyed BLAKE2b MAC.
- `v4.public`: Ed25519 signatures.
- `v3.local`: AES-256-CTR + HMAC-SHA384 (FIPS-compatible symmetric suite).
- `v3.public`: ECDSA P-384 + SHA-384 (FIPS-compatible asymmetric suite).

Unlike JWT, PASETO eliminates algorithm negotiation on the wire: `PasetoValidationOptions` pins allowed versions/purposes directly and binds `ImplicitAssertion` into the authentication tag.

## TOTP & Recovery Codes (`ITotpService` / `TotpService`)

- **RFC 6238 TOTP**: SHA-1, SHA-256, and SHA-512 with stack-allocated `TryComputeTotp(ReadOnlySpan<byte>, Span<char>, out int)` (`413 ns`, `0 B`).
- **Enrollment**: `CreateEnrollment(issuer, accountName)` returns a CSPRNG secret (`SecretBase32`) and properly escaped `otpauth://` URI.
- **Replay, input-length & brute-force protection**: `TotpService` rejects oversized inputs (max 64 chars for OTP codes, 128 chars for recovery codes), while `IMfaReplayStore` tracks last accepted time-step per `subjectKey` (rejecting immediate replays with `TokenErrorCode.ReplayDetected`) and enforces `MaxFailedAttempts` / `LockoutDuration`.
- **Single-use recovery codes**: `GenerateRecoveryCodes(count)` outputs plaintext codes for display once alongside keyed HMAC hashes (`HashedCodes`) verified in constant time by `VerifyRecoveryCode(...)`.

## Signed & Encrypted Action Tokens (`IActionTokenService` / `ActionTokenService`)

Designed for magic-link logins, email verification, password resets, invitations, and account deletions:

- **Authenticated encryption (`e2`)**: Setting `EncryptPayload = true` generates a 24-byte random salt per token, derives a unique 32-byte AES-256-GCM key and 12-byte nonce via HKDF-SHA256 (`bsk-action-aead-v2`), and encrypts the payload so emails, user IDs, and metadata never leak into URLs, browser history, or proxy logs without hitting static-key nonce-collision ceilings. Existing legacy `e` v1 encrypted tokens remain accepted during validation for zero-downtime upgrades.
- **Purpose & context binding**: `ExpectedPurpose`, `ExpectedTarget`, and `BindingContext` (for example a browser session hash) are bound into the AEAD AAD / MAC so a token issued for email verification cannot be replayed against password reset.
- **Single-use & post-revocation expiry enforcement**: `Validate` re-checks token expiration immediately after `ITokenRevocationProvider.IsRevoked(...)` (closing boundary TOCTOU races for both peek and consume calls), and `SingleUse = true` + `Consume = true` atomically records token consumption in `IOneTimeTokenConsumptionStore` and rejects subsequent attempts with `TokenErrorCode.AlreadyConsumed`.
