# Beskar.Audit Adapter (`Beskar.Tokens.Audit`)

`Beskar.Tokens.Audit` bridges both `ITokenAuditSink` (`Beskar.Tokens`) and `IPermissionAuditObserver` (`Beskar.Permissions`) into a tamper-evident SHA-256 hash-chained `Beskar.Audit` trail via a non-blocking dual-lane bounded channel.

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

## Dual-Lane Prioritization & Backpressure

`BeskarTokensAuditSink` separates high-volume successful checks from security-critical events so routine traffic spikes never drop security alerts:

- **Priority security lane**: revocations, key rotations, invalid signatures, replay/lockout detections, `PasswordVerificationFailed`, `PasswordRehashed`, and denied permission evaluations.
- **Standard lane**: routine allowed validations (`AuditSuccessfulValidations`) and allowed permission checks (`AuditAllowedPermissions`), including `PasswordVerified`.
- **Shielded drop & failure hooks**: `OnTokenEventDropped` and `OnPermissionEventDropped` run inside exception guards so telemetry faults never break request pipelines.
- **Deterministic flush**: Call `await auditSink.FlushAsync(ct)` during graceful shutdown (or in tests) to drain all queued records before verifying the SHA-256 chain with `AuditChainVerifier.VerifyAsync(...)`.

## Secret Redaction Guarantee

Audit records capture structured metadata (`TenantId`, `SubjectId`, `TokenId`, `KeyId`, `Format`, `Action`, `ErrorCode`, `DenyReason`, `Resource`) and never log plaintext API keys, raw JWT/PASETO strings, TOTP Base32 secrets, recovery codes, or plaintext passwords.
