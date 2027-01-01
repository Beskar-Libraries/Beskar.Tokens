<p align="center">
   <img src="https://raw.githubusercontent.com/Beskar-Libraries/Beskar.Tokens/main/Resources/banner.png" alt="Beskar.Tokens" width="100%" />
</p>
<p align="center">
   Fast, <code>.NET 11</code> native authentication primitives and compile-time bitmask RBAC.<br/>
   Prefixed API keys (<code>bsk_live_...</code>), span-based JWT (<code>HS*</code>/<code>ES*</code>/<code>RS*</code>/<code>PS*</code>/<code>EdDSA</code>/post-quantum FIPS 204 <code>ML-DSA</code>), PASETO v3/v4, RFC 6238 TOTP &amp; recovery codes, encrypted magic-link action tokens, RFC 9106 <code>Argon2id</code> password hashing with rotatable peppers, and source-generated 128/256/512-bit <code>[PermissionSet]</code> authorization.<br/>
   Zero reflection and NativeAOT-ready from single services to multi-tenant EF Core &amp; <code>Beskar.Pipelines</code> clusters.<br/><br/>
   <a href="#about">About</a>
   ·
   <a href="#nuget-packages-overview">NuGet Packages</a>
   ·
   <a href="#quick-start">Quick Start</a>
   ·
   <a href="#roslyn-source-generator">Source Generator</a>
   ·
   <a href="#security--post-quantum-readiness">Security &amp; Post-Quantum</a>
   ·
   <a href="#examples">Examples</a>
   ·
   <a href="#documentation">Documentation</a>
   ·
   <a href="#performance-benchmarks">Performance</a>
</p>
<br/>

---
<br/>

![.NET 11](https://img.shields.io/badge/.NET-11.0-blueviolet)
![Code Poetry](https://img.shields.io/badge/code-is_poetry-orange)
![Issues](https://img.shields.io/github/issues/Beskar-Libraries/Beskar.Tokens)
![Repo Size](https://img.shields.io/github/repo-size/Beskar-Libraries/Beskar.Tokens.svg)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/LICENSE.md)

> [!CAUTION]
> **Security-Critical Authentication & Authorization Primitives**
>
> `Beskar.Tokens` and `Beskar.Permissions` provide low-level authentication, cryptography, and authorization building blocks. Only use these libraries if you understand authentication and security engineering (key lifecycle management, token validation, revocation, cookie/CSRF hardening, and threat modeling) and are prepared to review and test your integration carefully. If you want a turnkey managed identity solution, use an established identity provider instead.

## About

- Built for **.NET 11**, NativeAOT-ready, and reflection-free on authentication and authorization hot paths.
- **Sub-nanosecond RBAC**: `1.29 ns` (`0 B`) 128-bit and `0.97 ns` (`0 B`) 512-bit bitmask permission checks (**6.8x to 9.1x faster** than `HashSet<string>` scope checks), with full `PermissionPolicyEngine` evaluation (explicit denies, scope attenuation, implication closure, tenant isolation, MFA freshness) at `46.5 ns` and `0 B` allocated.
- **Span-first credentials**: `148.5 ns` (`0 B`) API key parsing + CRC-32 check, `413.0 ns` (`0 B`) TOTP computation, `942.3 ns` full constant-time HMAC-SHA256 API key validation, `1.84 us` JWT HS256, `1.89 us` AES-256-GCM magic-link validation, `6.91 us` PASETO v3.local, and `47.1 us` post-quantum FIPS 204 `ML-DSA-65` JWT verification.
- **State-of-the-art password hashing**: Pure managed RFC 9106 `Argon2id` (`Argon2i`/`Argon2d` supported for verification) with OWASP 2024+ presets (`20.8 ms`, `167 B` heap allocated for a 19 MiB pooled matrix), PHC string encoding, rotatable server-side peppers, associated-data account binding, timing-safe `VerifyDummy`, and transparent PBKDF2-SHA256/512 migration.
- **Modular real-world RBAC**: Separate `[PermissionSet]` enums per domain coordinated by `SharedRoleCatalog`, hierarchical `PermissionScope` (`org:*`, `team:*`, `project:*`), nested teams, project-local groups, time-bounded JIT DB overrides, runtime role deviations, and server-side step-up MFA elevation windows (`IMfaElevationStore`).
- **Native Beskar ecosystem adapters**: First-class optional packages for ASP.NET Core, Entity Framework Core, `Beskar.Secrets`, `Beskar.Pipelines` (with MQTT v5.0 cluster revocation), and `Beskar.Audit` (SHA-256 hash-chained trails).

---

## NuGet Packages Overview

| Package / Project | Description | NuGet Link |
| :--- | :--- | :--- |
| **Beskar.Tokens** | Core credential engine: prefixed API keys, JWT (`HS*`/`ES*`/`RS*`/`PS*`/`EdDSA`/`ML-DSA`), PASETO v3/v4, TOTP/MFA & recovery codes, encrypted action tokens, RFC 9106 `Argon2id` password hasher, JWKS/AKP export, and in-memory stores. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Tokens.svg)](https://www.nuget.org/packages/Beskar.Tokens/) |
| **Beskar.Tokens.Contracts** | Lightweight zero-reflection contracts: token/MFA/API-key/password interfaces, options, result models, `TokenError`, and `[FastEnum]` enums. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Tokens.Contracts.svg)](https://www.nuget.org/packages/Beskar.Tokens.Contracts/) |
| **Beskar.Permissions** | Core authorization engine: `PermissionPolicyEngine<TMask>`, `ScopedPermissionEvaluator<TMask>`, `SharedRoleCatalog`, `PermissionMask512`, in-memory role/membership/override/MFA-elevation stores, and bundled Roslyn source generator. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Permissions.svg)](https://www.nuget.org/packages/Beskar.Permissions/) |
| **Beskar.Permissions.Contracts** | Lightweight authorization contracts: `[PermissionSet]`, `[Permission]`, `[PermissionRole]`, `IPermissionMask<TSelf>`, `PermissionScope`, `MfaElevationGrant`, and store/evaluator interfaces. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Permissions.Contracts.svg)](https://www.nuget.org/packages/Beskar.Permissions.Contracts/) |
| **Beskar.Tokens.AspNetCore** | Minimal API & middleware adapter: `UseBeskarTokens` (Bearer JWT/PASETO, `X-Api-Key`, session cookies), `MapBeskarJwks`, and `RequirePermissions<TMask>` on endpoints and `RouteGroupBuilder` with step-up MFA. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Tokens.AspNetCore.svg)](https://www.nuget.org/packages/Beskar.Tokens.AspNetCore/) |
| **Beskar.Permissions.EntityFrameworkCore** | Provider-agnostic EF Core adapter (`BeskarPermissionsDbContext`, `ApplyBeskarPermissionsModel`) persisting roles, teams/nested groups, memberships, overrides, and step-up MFA elevations across SQLite, PostgreSQL, and SQL Server. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Permissions.EntityFrameworkCore.svg)](https://www.nuget.org/packages/Beskar.Permissions.EntityFrameworkCore/) |
| **Beskar.Tokens.Secrets** | `Beskar.Secrets` adapter backing symmetric keys, asymmetric signing keys, and `Argon2id` password peppers with zero-downtime key rotation and version revocation. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Tokens.Secrets.svg)](https://www.nuget.org/packages/Beskar.Tokens.Secrets/) |
| **Beskar.Tokens.Pipelines** | `Beskar.Pipelines` adapter providing `CompositePipelineTokenAuthenticator`, `PipelinesRevocationBridge` (MQTT v5.0 cluster revocation), and `PipelinePermissionBridge`. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Tokens.Pipelines.svg)](https://www.nuget.org/packages/Beskar.Tokens.Pipelines/) |
| **Beskar.Tokens.Audit** | Non-blocking `Beskar.Audit` adapter routing token, password, MFA, and permission decisions into tamper-evident SHA-256 hash chains with zero plaintext secret leakage. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Tokens.Audit.svg)](https://www.nuget.org/packages/Beskar.Tokens.Audit/) |

---

## Quick Start

### 1. Declare a Compile-Time `[PermissionSet]`

```csharp
using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Viewer", "orders:read")]
[PermissionRole("Operator", "orders:write", Inherits = ["Viewer"])]
[PermissionRole("Admin", "*", Denies = ["security:impersonate"])]
public enum PlatformPermission
{
   [Permission("orders:read", Category = "Orders")]
   OrdersRead = 0,

   [Permission("orders:write", Category = "Orders", Implies = ["orders:read"])]
   OrdersWrite = 1,

   [Permission("orders:delete", Category = "Orders", Implies = ["orders:write"])]
   OrdersDelete = 2,

   [Permission("security:impersonate", Category = "Security")]
   SecurityImpersonate = 127
}
```

At compile time, `Beskar.Permissions.Generator` emits `PlatformPermissionMask` (wrapping `Flags128`, `Flags256`, or a low/high `Flags256` pair for 512-bit sets) and `PlatformPermissionCatalog` for O(1), `0 B` checks:

```csharp
var mask = PlatformPermissionMask.RoleOperator;
var canWrite = mask.HasAll(PlatformPermissionMask.OrdersRead | PlatformPermission.OrdersWrite);
var compact = mask.ToCompactString(); // Compact wire representation for JWT/API key claims
```

### 2. Issue API Keys, JWTs, PASETO Tokens & Hash Passwords

```csharp
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.DependencyInjection;

builder.Services.AddBeskarTokens(passwordHasherOptions: PasswordHasherOptions.OwaspInteractive);

// Prefixed API key with CRC-32 checksum, CIDR allow-list, and scope ceiling
var createdKey = await apiKeyService.CreateAsync(new ApiKeyCreateRequest
{
   OwnerId = "svc-checkout",
   TenantId = "acme",
   Name = "Checkout Worker",
   Environment = ApiKeyEnvironment.Live,
   Scopes = ["orders:read", "orders:write"],
   AllowedCidrs = ["10.20.0.0/16"]
});

// Post-quantum FIPS 204 ML-DSA-65 (or EdDSA / ES256 / HS256) JWT
var jwtResult = jwtService.Issue(new JwtIssueRequest
{
   Algorithm = JwtAlgorithm.MLDsa65,
   Subject = "user-42",
   Issuer = "https://auth.example.com",
   Audiences = ["orders-api"],
   TenantId = "acme",
   Roles = ["Operator"]
});

if (!jwtResult.HasValue)
{
   throw new InvalidOperationException(jwtResult.Error.Message);
}

var jwt = jwtResult.Success;

// RFC 9106 Argon2id PHC hash with account-bound associated data
var hashResult = passwordHasher.HashPassword(password.AsSpan(), "acme|user-42"u8);

if (!hashResult.HasValue)
{
   throw new InvalidOperationException(hashResult.Error.Message);
}

var passwordHash = hashResult.Success;
var verification = passwordHasher.VerifyPassword(password.AsSpan(), passwordHash.AsSpan(), "acme|user-42"u8);
```

### 3. Protect ASP.NET Core Endpoints with Step-Up MFA & EF Core Scopes

```csharp
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.DependencyInjection;
using Beskar.Tokens.AspNetCore;

builder.Services.AddBeskarTokens();
builder.Services.AddBeskarPermissionSetEntityFrameworkCore<PlatformPermissionMask, PlatformPermissionCatalog, AppDbContext>();

app.UseBeskarTokens(new BeskarTokenAuthOptions
{
   RejectInvalidCredentialsImmediately = true,
   JwtValidation = new JwtValidationOptions
   {
      AllowedAlgorithms = [JwtAlgorithm.EdDSA],
      ExpectedIssuer = "https://auth.example.com",
      ExpectedAudience = "orders-api"
   }
});

app.MapBeskarJwks();

var orders = app.MapGroup("/tenants/{tenantId}/orders")
   .RequirePermissions(
      PlatformPermissionMask.OrdersRead,
      targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string);

orders.MapDelete("/{id}", (string id) => Results.Ok(new { deleted = id }))
   .RequirePermissions(
      PlatformPermissionMask.OrdersDelete,
      requireMfa: true,
      maxMfaAge: TimeSpan.FromMinutes(15),
      targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string);
```

---

## Roslyn Source Generator

`Beskar.Permissions.Generator` targets `netstandard2.0` (strictly incremental, zero unpackaged runtime dependencies) and flows automatically when you reference `Beskar.Permissions` (or transitively via `Beskar.Tokens.AspNetCore`, `Beskar.Permissions.EntityFrameworkCore`, or `Beskar.Tokens.Pipelines`).

For every `[PermissionSet]` enum it emits:

- **Typed Mask Struct (`<Enum>Mask`)**: wraps `Flags128`, `Flags256`, or a low/high `Flags256` pair (`PermissionMask512` for bits `0..511`), exposing `Has`, `HasAll`, `HasAny`, bitwise operators (`|`, `&`, `~`, `^`), `ExpandImplications()`, wildcard masks (`Wildcard<Prefix>`), pre-compiled role masks (`Role<Name>` and `Role<Name>Denies`), and compact wire codecs (`m1.`, `m2.`, `m3.`).
- **Typed Catalog (`<Enum>Catalog`)**: `IPermissionCatalog<TMask>` implementation exposing scope parsing/formatting, transitive implication expansion, direct unexpanded role grant resolution (`TryGetRoleDirectMask`), and default role grant/deny resolution with zero reflection.
- **Compile-time diagnostics `BP0001`-`BP0011`**:
  - `BP0001` (Error): invalid `[PermissionSet]` target (inaccessible, generic, or `file`-local type/container).
  - `BP0002` / `BP0003` / `BP0004` (Error): bit index out of mask width capacity, negative bit index, or duplicate bit index.
  - `BP0005` / `BP0006` (Error): duplicate or invalid scope name.
  - `BP0007` / `BP0008` (Error): unknown permission/role reference or circular implication/inheritance cycle.
  - `BP0009` / `BP0010` (Error): duplicate `[PermissionRole]` name or invalid custom `MaskTypeName`.
  - `BP0011` (Warning): deprecated permission directly referenced in a role.

---

## Security & Post-Quantum Readiness

- **Fail-closed token verification**: Explicit `AllowedAlgorithms` allow-lists (`alg=none` and symmetric/asymmetric confusion rejected), bounded keyless asymmetric fallback (`DefaultMaxKeylessFallbackKeys = 16`), strict canonical Base64Url decoding, mandatory `exp` checks with post-revocation re-verification, clock-skew bounds, CIDR matching, and per-token HKDF-derived AEAD keys for encrypted action tokens (`e2`).
- **Post-quantum cryptography**:
  - Symmetric primitives use 256-bit keys (`AES-256-GCM`, `XChaCha20-BLAKE2b`, `AES-256-CTR + HMAC-SHA384`, `HMAC-SHA256/512`, `Argon2id`) delivering 128-bit quantum security against Grover's algorithm.
  - Asymmetric JWT signing supports **FIPS 204 `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`** (`AsymmetricKeyAlgorithm.MLDsa44/65/87`) with `AKP` JWKS export alongside `EdDSA` (Ed25519), `ES256/384/512`, `RS256/384/512`, and `PS256/384/512`.
- **Memory discipline**: Key rings and `Argon2id` lane matrices zero sensitive buffers via `CryptographicOperations.ZeroMemory` inside `finally` blocks, and DI registrations clone symmetric/pepper key templates per `ServiceProvider` build.
- **Step-up MFA & replay defense**: TOTP enforces per-subject replay prevention and failed-attempt lockouts; `IMfaElevationStore` tracks scope- and session-bound elevation windows with tick-exact expiration and bounded fail-closed eviction.

---

## Examples

Runnable end-to-end samples live in [`Examples/`](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples):

- [**Enterprise Showcase (`Beskar.Tokens.Demo`)**](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples/Beskar.Tokens.Demo): Flags128 RBAC, prefixed API keys with CRC-32/rotation/MQTT revocation, JWT ES384 + PASETO v3/v4 + `Beskar.Secrets` key rotation, TOTP replay & recovery codes, encrypted magic links, RFC 9106 `Argon2id`, post-quantum `ML-DSA-65` JWT + `AKP` JWKS, and SHA-256 `Beskar.Audit` verification.
- [**ASP.NET Core (`Beskar.Tokens.AspNetCore.Example`)**](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples/Beskar.Tokens.AspNetCore.Example): `UseBeskarTokens`, `MapBeskarJwks`, `RouteGroupBuilder.RequirePermissions`, tenant isolation, `X-Api-Key` attenuation, explicit role denies, and server-side `IMfaElevationStore` step-up MFA elevation.
- [**Full-Stack Projects & Teams (`Beskar.Permissions.ProjectsApp.Example`)**](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples/Beskar.Permissions.ProjectsApp.Example): SQLite EF Core app demonstrating modular `OrgPermission` + `ProjectPermission` + 512-bit `EnterpriseFeaturePermission`, `SharedRoleCatalog`, nested teams, project-local groups, explicit deny groups, JIT expiring DB overrides, runtime role deviations, and persisted step-up MFA elevations with `PruneExpiredAsync()`.
- [**Pipelines Cluster (`Beskar.Tokens.Pipelines.Example`)**](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples/Beskar.Tokens.Pipelines.Example): Two-node cluster with declarative `[HttpEndpoint]` commands/queries, `CompositePipelineTokenAuthenticator`, `PipelinePermissionStage`, idempotent replay, `InMemoryTransportContext` dispatch, and MQTT v5.0 token revocation.
- [**Secrets Rotation (`Beskar.Tokens.Secrets.Example`)**](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples/Beskar.Tokens.Secrets.Example): Zero-downtime rotation and version revocation across `Beskar.Secrets` symmetric, asymmetric, and `Argon2id` password pepper key rings.
- [**Audit Trail (`Beskar.Tokens.Audit.Example`)**](https://github.com/Beskar-Libraries/Beskar.Tokens/tree/main/Examples/Beskar.Tokens.Audit.Example): Non-blocking `BeskarTokensAuditSink` recording API keys, JWTs, TOTP lockouts, `Argon2id` checks, and permission decisions into verified SHA-256 hash chains with zero secret leakage.

---

## Documentation

Detailed reference guides live in [`Documentation/`](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/README.md):

- **Core Guides**
  - [Tokens, API Keys, JWT, PASETO, TOTP & Action Tokens](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Core/Tokens-And-Credentials.md)
  - [RFC 9106 Argon2id Password Hashing & Pepper Rotation](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Core/Password-Hashing-Argon2.md)
  - [Permissions, Modular Catalogs, Scopes & Source Generator](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Core/Permissions-And-Source-Generator.md)
  - [Security Hardening, Post-Quantum Posture & NativeAOT](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Core/Security-And-NativeAOT.md)
- **Adapter Guides**
  - [ASP.NET Core (`Beskar.Tokens.AspNetCore`)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Adapters/AspNetCore.md)
  - [Entity Framework Core (`Beskar.Permissions.EntityFrameworkCore`)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Adapters/EntityFrameworkCore.md)
  - [Beskar.Secrets (`Beskar.Tokens.Secrets`)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Adapters/Secrets.md)
  - [Beskar.Pipelines (`Beskar.Tokens.Pipelines`)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Adapters/Pipelines.md)
  - [Beskar.Audit (`Beskar.Tokens.Audit`)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/Documentation/Adapters/Audit.md)

---

## Performance Benchmarks

> [!NOTE]
> **Reference Machine:**
> CPU: AMD Ryzen 9 9950X3D2 (16 cores / 32 threads),
> Memory: 64 GB DDR5,
> Runtime: `.NET 11.0.0` (`X64 RyuJIT x86-64-v4`)
>
> **Method:** BenchmarkDotNet `v0.16.0-preview.2` `ShortRun` (`[MemoryDiagnoser]`).
> **Reproduce:** Run `dotnet run -c Release --project Benchmarks/Beskar.Tokens.Benchmarks -- --filter *`.

### Permissions (`PermissionBenchmarks`)

| Operation | Mean | Ratio | Allocated |
| :--- | ---: | ---: | ---: |
| `HashSet<string>` Scope Lookup *(Baseline)* | 8.80 ns | 1.00 | 0 B |
| **`Flags128` Direct Bitmask (`HasAll`)** | **1.29 ns** | **0.15** | **0 B** |
| **`PermissionMask512` Direct Bitmask (`HasAll`)** | **0.97 ns** | **0.11** | **0 B** |
| **Full `PermissionPolicyEngine` (128-bit)** | **46.49 ns** | **5.29** | **0 B** |
| **Full `PermissionPolicyEngine` (512-bit)** | **148.74 ns** | **16.91** | **0 B** |

### Token Parsing & Cryptographic Validation (`TokenValidationBenchmarks`)

| Operation | Mean | Allocated |
| :--- | ---: | ---: |
| **`ApiKeyParser.TryParse` + CRC-32** | **148.5 ns** | **0 B** |
| **RFC 6238 TOTP Code Compute (`stackalloc`)** | **413.0 ns** | **0 B** |
| **Full API Key Validate (Lookup + HMAC-SHA256)** | **942.3 ns** | **480 B** |
| **JWT `HS256` Validate** | **1.84 us** | **1,256 B** |
| **Encrypted Magic-Link Action Token (`AES-256-GCM`)** | **1.89 us** | **696 B** |
| **PASETO `v3.local` (`AES-256-CTR` + `HMAC-SHA384`)** | **6.91 us** | **2,136 B** |
| **PASETO `v4.local` (`XChaCha20` + `BLAKE2b`)** | **9.72 us** | **1,672 B** |
| **JWT `ML-DSA-65` Post-Quantum (FIPS 204)** | **47.13 us** | **1,264 B** |
| **JWT `ES256` (`ECDSA P-256`)** | **120.72 us** | **1,520 B** |
| **JWT `EdDSA` (Managed `Ed25519`)** | **512.46 us** | **1,392 B** |

### Password Hashing (`PasswordHashBenchmarks`)

| Operation | Mean | Ratio | Allocated |
| :--- | ---: | ---: | ---: |
| Legacy `PBKDF2-SHA512` Verify (210,000 iter) *(Baseline)* | 74.13 ms | 1.00 | 60 B |
| **`Argon2id` Verify (OWASP 19 MiB, t=2, p=1, peppered)** | **20.80 ms** | **0.28** | **167 B** |
| **`Argon2id` Hash (OWASP 19 MiB, t=2, p=1, peppered)** | **21.69 ms** | **0.29** | **719 B** |

---

## License

Beskar.Tokens is free, source-available software licensed under the [MIT + No Capture License (MITNC-1.1)](https://github.com/Beskar-Libraries/Beskar.Tokens/blob/main/LICENSE.md).

Disclaimer: Beskar.Tokens is an independent, free, source-available software project and is not affiliated with, endorsed by, or sponsored by The Walt Disney Company or Lucasfilm Ltd.
