# Security Policy

## Supported Versions

We actively provide security updates for the latest release series of `Beskar.Tokens` and `Beskar.Permissions`.

## Reporting a Vulnerability

We take the security of `Beskar.Tokens` and `Beskar.Permissions` seriously. If you discover a potential security vulnerability, please do not disclose it publicly via GitHub issues. Instead, follow this process:

1. **Private Report:** Submit a private vulnerability report via [GitHub Security Advisories](https://github.com/Beskar-Libraries/Beskar.Tokens/security/advisories/new).
2. **Details to Include:**
   * A clear description of the vulnerability and affected package/primitive.
   * Potential impact and attacker model.
   * Minimal reproduction steps or a Proof of Concept (PoC).
3. **Response Time:** You can expect an acknowledgment within 48-72 hours.

## Our Approach to Security Changes

* The maintainer reserves the **exclusive right** to determine whether a reported issue constitutes a security vulnerability.
* We reserve the right to accept, reject, or modify any proposed security patches or PRs.
* Security-related PRs opened without prior private coordination may be closed to prevent premature disclosure.

## Best Practices for Users

When deploying **Beskar.Tokens** and **Beskar.Permissions** in production:
* Pin explicit `AllowedAlgorithms` on `JwtValidationOptions` and `AllowedVersions` / `AllowedPurposes` on `PasetoValidationOptions`; never enable algorithm auto-selection across symmetric and asymmetric schemes.
* Prefer **PASETO `v4.local`** (`XChaCha20-Poly1305`) for encrypted session cookies/tokens and **FIPS 204 `ML-DSA-65`** (or `Ed25519` where size-constrained) for asymmetric cross-service JWT verification.
* Pair `IPasswordHasher` (**RFC 9106 Argon2id**) with an isolated rotatable pepper via `UseBeskarSecretsPasswordPepper(...)` and account-bound associated data (`associatedData`), and always invoke `VerifyDummy(...)` when an account lookup misses.
* Enable `EnforceCookieCsrfProtection = true` (default) and `RequireOriginHeadersForCookieWrites = true` whenever `SessionCookieName` is configured in ASP.NET Core.
* Store TOTP seeds sealed at rest via `Beskar.Secrets` `EnvelopeProtector` bound to per-user AAD, and enforce `requireMfa: true` + `maxMfaAge` backed by `IMfaElevationStore` for privileged actions.
* Use `Beskar.Tokens.Audit` and `Beskar.Tokens.Pipelines` MQTT revocation sync across multi-node clusters.

## Code Integrity

To maintain the security of the codebase, ensure all contributions follow `CodeStyle.md`:
* **Indentation:** 3 spaces.
* **Language:** C# (English comments).

---
*Thank you for helping keep Beskar.Tokens and Beskar.Permissions secure.*
