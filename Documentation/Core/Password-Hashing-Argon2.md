# RFC 9106 Argon2id Password Hashing & Pepper Rotation

`Beskar.Tokens` ships a pure managed, reflection-free implementation of **RFC 9106 Argon2** (`Argon2id`, `Argon2i`, `Argon2d`) exposed through `IPasswordHasher` and `Argon2idPasswordHasher`.

## Algorithm Verification & Memory Discipline

- Verified against official RFC 9106 Section 5 test vectors (`Argon2d`, `Argon2i`, `Argon2id`), all 16 official `P-H-C/phc-winner-argon2` v19 reference vectors (up to 256 MiB), and OpenSSL `evpkdf_argon2` vectors.
- Memory blocks are rented from `ArrayPool<ulong>` and deterministically scrubbed with `CryptographicOperations.ZeroMemory` inside `finally` blocks before returning to the pool.
- Under the OWASP 2024+ interactive preset (19 MiB, 2 iterations, 1 lane), a full peppered `VerifyPassword` allocates only `167 B` on the managed heap and runs in `~20.8 ms`.

## Configuration Presets (`PasswordHasherOptions`)

| Preset | Memory (`m`) | Iterations (`t`) | Parallelism (`p`) | Intended Use |
| :--- | ---: | ---: | ---: | :--- |
| `PasswordHasherOptions.OwaspInteractive` *(default)* | 19,456 KiB (19 MiB) | 2 | 1 | Web/API interactive logins |
| `PasswordHasherOptions.OwaspHighSecurity` | 65,536 KiB (64 MiB) | 3 | 1 | High-privilege / admin vaults |
| `PasswordHasherOptions.Testing` | 64 KiB | 2 | 1 | Fast deterministic unit tests only |

Verification DoS ceilings protect servers from crafted malicious hashes:
- `MaxPasswordLengthBytes = 1024`
- `MaxAllowedMemorySizeKiB = 262_144` (256 MiB)
- `MaxAllowedIterations = 32`
- `MaxAllowedParallelism = 8`
- `MaxAllowedPbkdf2Iterations = 2_000_000`
- `NormalizeUnicode = true` (Unicode NFC normalization before UTF-8 encoding).

## PHC String Format

`Argon2idPasswordHasher` produces canonical unpadded Base64 PHC strings:

```text
$argon2id$v=19$m=19456,t=2,p=1$salt$hash
$argon2id$v=19$m=19456,t=2,p=1,kid=tokens-pepper:v2$salt$hash
```

When a server-side pepper is active (`IPasswordPepperProvider`), the pepper key identifier is recorded in `kid=...` while the secret pepper bytes are fed into RFC 9106's keyed secret parameter (`K`) - never concatenated naively with the password.

## Account Binding (`associatedData`)

Pass stable account/tenant context into `associatedData` (RFC 9106 parameter `X`) to cryptographically bind a hash to its owning account:

```csharp
var aad = Encoding.UTF8.GetBytes($"{tenantId}|{userId}");
var hashResult = hasher.HashPassword(password.AsSpan(), aad);

if (!hashResult.HasValue)
{
   throw new InvalidOperationException(hashResult.Error.Message);
}

var encoded = hashResult.Success;
var result = hasher.VerifyPassword(password.AsSpan(), encoded.AsSpan(), aad);
```

If an attacker with SQL write access copies a password hash row from one user to another, verification fails because `associatedData` differs.

## Server-Side Pepper Rotation & Transparent Rehash

1. A password hashed under pepper `v1` embeds `kid=tokens-pepper:v1`.
2. Rotate the pepper to `v2` (via `InMemoryPasswordPepperProvider` or `Beskar.Tokens.Secrets`).
3. On login, `VerifyPassword` resolves `v1` to verify the existing hash and returns `PasswordVerificationStatus.SuccessRehashNeeded` (`result.IsValid == true`, `result.NeedsRehash == true`).
4. Immediately call `HashPassword(...)` and persist the upgraded `v2` PHC string.
5. Once migration completes, revoking `v1` causes any remaining `v1` hashes to fail closed with `TokenErrorCode.KeyRevoked`.

## Legacy PBKDF2 Migration & Account-Enumeration Defense

- **Legacy PBKDF2**: Disabled by default (`AllowLegacyPbkdf2Verification = false`). When opted in (`AllowLegacyPbkdf2Verification = true`), existing `$pbkdf2-sha512$i=...` and `$pbkdf2-sha256$i=...` hashes verify in constant time (enforcing `MinPbkdf2Iterations` / `MaxAllowedPbkdf2Iterations`) and always report `NeedsRehash = true` so users upgrade transparently to `Argon2id` on next login.
- **Timing side-channel mitigation**: When an account lookup returns no user during login, call `passwordHasher.VerifyDummy(password.AsSpan())` to perform a full `Argon2id` computation at active cost parameters before returning a generic login error.

## Audit Trail Integration

When an `ITokenAuditSink` (such as `Beskar.Tokens.Audit`) is registered, `Argon2idPasswordHasher` emits shielded `TokenAuditAction.PasswordVerified` and `TokenAuditAction.PasswordVerificationFailed` events under `TokenFormat.PasswordHash` without ever exposing plaintext passwords or PHC hash material.
