# Security Hardening, Post-Quantum Posture & NativeAOT

## Fail-Closed Cryptographic Invariants

- **Constant-time secret comparisons**: API key HMAC verification, PASETO MAC checks, action token verification, recovery codes, and `Argon2id` hash comparisons use `CryptographicOperations.FixedTimeEquals`.
- **No algorithm confusion or keyless CPU amplification**: `JwtTokenService` rejects `alg=none`, rejects symmetric tokens presented as asymmetric (and vice versa), and validates incoming `alg` headers against `JwtValidationOptions.AllowedAlgorithms` before touching key rings. `InMemoryAsymmetricTokenKeyProvider` caps keyless fallback verification (`DefaultMaxKeylessFallbackKeys = 16`, configurable down to `0`) so large multi-key rings fail closed before cryptographic work when `kid` is omitted.
- **Per-token AEAD keys & post-revocation expiry re-checks**: Encrypted action tokens (`e2`) derive a unique AES-256-GCM key and nonce per token from a 24-byte random salt via HKDF-SHA256, and JWT, PASETO, and action token validation all re-check expiration immediately after revocation lookups to close boundary TOCTOU windows.
- **Canonical Base64Url & wire validation**: Non-canonical padding/bits, control characters, CR/LF injection, oversized OTP/recovery inputs, and oversized payloads are rejected prior to JSON parsing or cryptographic operations.
- **Bounded stores & audit lanes never fail open**:
  - `InMemoryTokenRevocationProvider`, `InMemoryOneTimeTokenConsumptionStore`, and `InMemoryMfaReplayStore` track active-eviction watermarks so bounded eviction fails closed until evicted windows expire.
  - `InMemoryMfaElevationStore` bounds active entries (`maxEntries`) by pruning expired grants and evicting soonest-expiring windows so attackers cannot exhaust memory or bypass MFA.
  - `InMemoryPasswordPepperProvider` refuses re-registering previously revoked key identifiers.
  - `BeskarTokensAuditSink` isolates high-volume unauthenticated validation failures in a dedicated bounded lane so malformed-token floods cannot evict or starve critical security lifecycle mutations or authorization denials.
- **Fail-closed authorization & group lifecycle hygiene**: Compile-time `[PermissionRole]`s resolve unexpanded direct grants so explicit denies suppress implied permissions, `DeleteGroupAsync` cascades group override cleanup via `IPermissionGroupDeletionHandler`, and configured `scopeResolver` / `targetTenantResolver` delegates fail closed on empty results.
- **Shielded audit & telemetry callbacks**: Exceptions thrown by `ITokenAuditSink`, `IPermissionAuditObserver`, or drop callbacks are isolated so failing telemetry never converts a valid response or handled `401`/`403` into a `500`.

## Post-Quantum Cryptography Posture

| Threat | Algorithm / Primitive | Quantum Security Posture |
| :--- | :--- | :--- |
| Symmetric token encryption & MACs | `PASETO v4.local` (`XChaCha20` + `BLAKE2b`), `PASETO v3.local` (`AES-256-CTR` + `HMAC-SHA384`), `ActionTokens` (`AES-256-GCM`), API key `HMAC-SHA256` | 256-bit symmetric keys retain ~128-bit security under Grover's algorithm (quantum-resistant). |
| Password storage | RFC 9106 `Argon2id` + 256-bit rotatable server-side pepper | Memory-hard + 256-bit digest/pepper (quantum-resistant). |
| Asymmetric JWT signatures | **FIPS 204 `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`** (`JwtAlgorithm.MLDsa44/65/87`) | Module-lattice signatures standardized by NIST FIPS 204; `ML-DSA-65` verifies in `47.1 us` (`1,264 B`) and exports RFC-aligned `AKP` JWKS. |
| Classical asymmetric interop | `EdDSA` (`Ed25519`), `ES256`/`ES384`/`ES512`, `RS256`/`PS256` | Full OIDC/OAuth2 compatibility while migrating to `ML-DSA` or symmetric `PASETO v4.local`. |

Check `MLDsa.IsSupported` at startup before generating `AsymmetricKeyAlgorithm.MLDsa44/65/87` keys on platforms whose OS crypto backend may not yet expose FIPS 204.

## Deterministic Key Zeroization & Reusable DI Key Material

- Key providers (`InMemorySymmetricTokenKeyProvider`, `InMemoryAsymmetricTokenKeyProvider`, `InMemoryPasswordPepperProvider`) scrub key bytes inside `finally` blocks on `Dispose()`.
- `Argon2` scrubs rented `ArrayPool<ulong>` work matrices and intermediate password/pepper buffers inside `finally` blocks before returning arrays to the pool.
- `AddBeskarTokens(...)` clones symmetric and pepper templates per `BuildServiceProvider()` call so multiple containers built from one `IServiceCollection` own independent key material.

## Time Determinism (`TimeProvider`)

Every expiration, clock-skew, rotation-grace, TOTP window, lockout, JIT override, and step-up MFA elevation check reads from an injected `TimeProvider` (defaulting to `TimeProvider.System`). All persisted timestamps in EF Core use UTC ticks (`long`) to eliminate Unix-second truncation and database timezone drift.

## NativeAOT & Full Trimming (`TrimMode=full`)

- Core contracts, token services, `Argon2id`, `Beskar.Permissions`, the Roslyn source generator, and `Beskar.Tokens.AspNetCore` are 100% reflection-free (`System.Text.Json` parsing uses `Utf8JsonReader` / `Utf8JsonWriter` directly without reflection serialization).
- All DI registrations are closed-generic (`AddBeskarPermissionSet<TMask, TCatalog>()`) so no `MakeGenericType` over value types (`struct` masks) occurs under NativeAOT.
- Every core and non-EF-Core NuGet package ships with `<IsAotCompatible>true</IsAotCompatible>` and is verified under `PublishTrimmed=true` + `TrimMode=full`.
