# Beskar.Tokens & Beskar.Permissions Documentation

Reference guides for `Beskar.Tokens` and `Beskar.Permissions` (`.NET 11`, NativeAOT-ready).

## Core
* [Tokens, API Keys, JWT, PASETO, TOTP & Action Tokens](Core/Tokens-And-Credentials.md) - prefixed API keys (`bsk_live_...`), span-based JWT (`HS*`/`ES*`/`RS*`/`PS*`/`EdDSA`/`ML-DSA`), PASETO v3/v4, RFC 6238 TOTP & recovery codes, and signed/encrypted magic-link action tokens.
* [RFC 9106 Argon2id Password Hashing & Pepper Rotation](Core/Password-Hashing-Argon2.md) - `Argon2idPasswordHasher`, OWASP presets, PHC string format, rotatable server-side peppers, associated-data account binding, `VerifyDummy`, legacy PBKDF2 migration, and pooled memory zeroization.
* [Permissions, Modular Catalogs, Scopes & Source Generator](Core/Permissions-And-Source-Generator.md) - `[PermissionSet]` (`Flags128`, `Flags256`, `PermissionMask512`), `SharedRoleCatalog`, hierarchical `PermissionScope`, nested teams/groups, runtime DB overrides & role deviations, step-up MFA elevation windows, and diagnostics `BP0001`-`BP0011`.
* [Security Hardening, Post-Quantum Posture & NativeAOT](Core/Security-And-NativeAOT.md) - fail-closed cryptographic invariants, post-quantum readiness (symmetric 256-bit + FIPS 204 `ML-DSA`), key zeroization, `TimeProvider` determinism, and full-trimming guidance.

## Adapters
* [ASP.NET Core (`Beskar.Tokens.AspNetCore`)](Adapters/AspNetCore.md) - `UseBeskarTokens`, `BeskarTokenAuthOptions`, `MapBeskarJwks`, `RequirePermissions<TMask>` on endpoints and `RouteGroupBuilder`, tenant/scope resolvers, and step-up MFA.
* [Entity Framework Core (`Beskar.Permissions.EntityFrameworkCore`)](Adapters/EntityFrameworkCore.md) - `BeskarPermissionsDbContext`, `ApplyBeskarPermissionsModel`, all 6 entities, EF Core role/membership/override/MFA-elevation stores, `PruneExpiredAsync()`, and provider collation safety.
* [Beskar.Secrets (`Beskar.Tokens.Secrets`)](Adapters/Secrets.md) - `SecretsSymmetricTokenKeyProvider`, `SecretsAsymmetricTokenKeyProvider`, `SecretsPasswordPepperProvider`, DI extensions, rotation, and version revocation.
* [Beskar.Pipelines (`Beskar.Tokens.Pipelines`)](Adapters/Pipelines.md) - `CompositePipelineTokenAuthenticator`, `PipelinesRevocationBridge` (MQTT v5.0 cluster revocation), `PipelinePermissionBridge`, and custom `PipelinePermissionStage`.
* [Beskar.Audit (`Beskar.Tokens.Audit`)](Adapters/Audit.md) - `BeskarTokensAuditSink`, `TokenAuditOptions`, priority security lane vs sampled allow lane, drop callbacks, zero secret leakage, and SHA-256 hash-chain verification.
