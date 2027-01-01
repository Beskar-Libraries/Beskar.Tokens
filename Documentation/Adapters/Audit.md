# Beskar.Audit Adapter (`Beskar.Tokens.Audit`)

`Beskar.Tokens.Audit` bridges both `ITokenAuditSink` (`Beskar.Tokens`) and `IPermissionAuditObserver` (`Beskar.Permissions`) into a tamper-evident SHA-256 hash-chained `Beskar.Audit` trail via a non-blocking three-lane bounded channel architecture.

## Dependency Injection Setup

```csharp
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;

builder.Services
   .AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
   .AddInMemorySink();

builder.Services.AddBeskarTokensAudit(new TokenAuditOptions
{
   Category = "security.auth",
   AuditSuccessfulValidations = true,
   AuditAllowedPermissions = true,
   OnTokenEventDropped = static evt => { /* metrics hook */ },
   OnPermissionEventDropped = static evt => { /* metrics hook */ }
});
```

## Three-Lane Prioritization & Flood Isolation

`BeskarTokensAuditSink` isolates high-volume unauthenticated validation failures and routine checks from critical security lifecycle events so malformed-token floods or traffic spikes never drop security alerts:

- **Priority security lane**: lifecycle mutations and high-impact security events (`ApiKeyCreated`, `ApiKeyRotated`, `ApiKeyRevoked`, `TokenRevoked`, `ActionTokenConsumed`, `TotpEnrolled`, `TotpLockedOut`, `RecoveryCodesGenerated`, `RecoveryCodeConsumed`, `PasswordRehashed`) and denied permission evaluations.
- **Validation-failure lane**: high-volume pre-auth validation failures (`JwtValidationFailed`, `PasetoValidationFailed`, `ApiKeyValidationFailed`, `ActionTokenValidationFailed`, `TotpVerificationFailed`, `RecoveryCodeFailed`, `PasswordVerificationFailed`), isolated in their own bounded channel so unauthenticated malformed-token floods cannot evict or starve the priority or routine lanes.
- **Routine lane**: routine successful validations (`AuditSuccessfulValidations`), token issuances, and allowed permission checks (`AuditAllowedPermissions`), including `PasswordVerified`.
- **Shielded drop & failure hooks**: `OnTokenEventDropped` and `OnPermissionEventDropped` run inside exception guards so telemetry faults never break request pipelines.
- **Deterministic flush**: Call `await auditSink.FlushAsync(ct)` during graceful shutdown (or in tests) to drain all three lanes before verifying the SHA-256 chain with `AuditChainVerifier.VerifyAsync(...)`.

## Secret Redaction Guarantee

Audit records capture structured metadata (`TenantId`, `SubjectId`, `TokenId`, `KeyId`, `Format`, `Action`, `ErrorCode`, `DenyReason`, `Resource`) and never log plaintext API keys, raw JWT/PASETO strings, TOTP Base32 secrets, recovery codes, or plaintext passwords.
