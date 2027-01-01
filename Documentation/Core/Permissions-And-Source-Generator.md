# Permissions, Modular Catalogs, Scopes & Source Generator

`Beskar.Permissions` compiles declarative `[PermissionSet]` enums into stack-allocated bitmasks backed by `Beskar.Memory` (`Flags128`, `Flags256`, or a low/high `Flags256` pair for 512-bit catalogs) for O(1), `0 B` authorization checks.

## Recommended Pattern: Modular `[PermissionSet]` per Domain

Instead of cramming every application feature into one global enum, define focused enums per bounded domain (`OrgPermission`, `ProjectPermission`, `BillingPermission`) and coordinate cross-domain role names with `SharedRoleCatalog`:

```csharp
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Viewer", "code:read")]
[PermissionRole("Contributor", "code:push", Inherits = ["Viewer"])]
[PermissionRole("Maintainer", "pr:merge", "deploy:staging", Inherits = ["Contributor"])]
[PermissionRole("Owner", "*")]
public enum ProjectPermission
{
   [Permission("code:read", Category = "Code")]
   CodeRead = 0,

   [Permission("code:push", Category = "Code", Implies = ["code:read"])]
   CodePush = 1,

   [Permission("pr:merge", Category = "Code", Implies = ["code:push"])]
   PrMerge = 2,

   [Permission("deploy:staging", Category = "Deploy", Implies = ["code:read"])]
   DeployStaging = 10,

   [Permission("deploy:prod", Category = "Deploy", Implies = ["deploy:staging"])]
   DeployProd = 11
}
```

### Mask Widths (`PermissionMaskWidth`)

- `Bits128`: bit indices `0..127`, backed by `Beskar.Memory.Flags.Flags128` (`m1.` wire prefix).
- `Bits256`: bit indices `0..255`, backed by `Beskar.Memory.Flags.Flags256` (`m2.` wire prefix).
- `Bits512`: bit indices `0..511`, backed by `PermissionMask512` (low + high `Flags256` pair, `m3.` wire prefix).
- `Auto`: selects the narrowest width (`Bits128`, `Bits256`, or `Bits512`) that fits the highest declared enum value.

### Cross-Domain Roles (`SharedRoleCatalog`)

```csharp
var sharedCatalog = new SharedRoleCatalog();
sharedCatalog.ConfigureRole("SecurityAuditor", role => role
   .On(orgRoles, OrgPermissionMask.ProjectsList | OrgPermissionMask.AuditRead)
   .On(projectRoles, ProjectPermissionMask.CodeRead, explicitDenyMask: ProjectPermissionMask.DeployProd),
   tenantId: "acme");
```

## Policy Evaluation Order (`PermissionPolicyEngine<TMask>`)

`PermissionPolicyEngine<TMask>.Evaluate(in PermissionEvaluationRequest<TMask>)` evaluates every check deterministically with `0 B` heap allocation:

1. **Authentication**: rejects unauthenticated principals (`Unauthenticated`).
2. **Tenant isolation**: rejects cross-tenant access when `TargetTenantId` does not match `TenantId` (`TenantMismatch`).
3. **Deny-before-implication expansion**: removes `ExplicitDenyMask` from unexpanded direct grants (including compile-time `[PermissionRole]` direct grants resolved via `IPermissionCatalog<TMask>.TryGetRoleDirectMask`) before optionally expanding compile-time transitive implications (`ExpandImplications = true`), then re-applies `ExplicitDenyMask` so denying an implying grant suppresses derived permissions and `ExpandImplications = false` is honored uniformly.
4. **Explicit deny precedence**: any required bit blocked by `ExplicitDenyMask` fails closed (`ExplicitlyDenied`) regardless of role or override grants.
5. **Scope attenuation**: when an API key or attenuated token specifies a narrower ceiling (`HasScopeAttenuation = true`), required bits outside `ScopeAttenuationMask` fail with `AttenuatedByScope`.
6. **Grant check**: verifies `EffectiveMask.HasAll(RequiredMask)` (`MissingPermissions` if incomplete).
7. **Step-up MFA freshness**: when `RequireMfa = true`, enforces a valid verified MFA timestamp (rejecting missing or `DateTimeOffset.MinValue` timestamps with `MfaRequired`) within `MaxMfaAge` and any active elevation window (`MfaExpired`).

## Hierarchical Scopes, Nested Teams & Runtime Overrides

`IScopedPermissionEvaluator<TMask>` (`ScopedPermissionEvaluator<TMask>`) combines:
- **Hierarchical `PermissionScope`**: `PermissionScope.Chain(PermissionScope.Organization("acme"), PermissionScope.Project("proj-apollo"))` (implements `ISpanParsable<PermissionScope>` and `ISpanFormattable`).
- **Teams & nested groups (`IPermissionMembershipStore`)**: subjects inherit roles and overrides from parent groups (for example `team:backend` -> `team:engineering`) and project-local groups (`proj-apollo:release-squad`) strictly within matching scopes.
- **Runtime DB role deviations (`IRolePermissionStore<TMask>`)**: tenant-specific role grants/denies stored in memory or EF Core override compile-time `[PermissionRole]` defaults and revert cleanly when removed.
- **Time-bounded JIT overrides (`ISubjectPermissionOverrideStore<TMask>`)**: per-user or per-group additive grants and explicit denies with optional `ExpiresAtUtc` and audit `Reason`. Group deletions automatically cascade override removal via `IPermissionGroupDeletionHandler` / `RemoveAllGroupOverridesAsync` so reused group identifiers never inherit orphaned overrides.

## Step-Up MFA Elevation Windows (`IMfaElevationStore`)

When sensitive actions require recent MFA without reissuing stateless JWTs:
1. Verify TOTP or another second factor.
2. Call `mfaElevationStore.GrantElevationAsync(subjectId, TimeSpan.FromMinutes(30), tenantId, sessionId, scope, method: "totp")`.
3. `ScopedPermissionEvaluator<TMask>` automatically normalizes whitespace `SessionId` values and checks `IMfaElevationStore` when a request requires MFA and the token lacks a fresh `amr` claim, respecting tenant, session, and `scopeHierarchy` boundaries.

`InMemoryMfaElevationStore` enforces a bounded capacity (`maxEntries`, default `100_000`) by pruning expired entries first and evicting soonest-expiring windows rather than failing open.

## Roslyn Source Generator Diagnostics (`BP0001`-`BP0011`)

| ID | Severity | Meaning |
| :--- | :--- | :--- |
| `BP0001` | Error | Invalid `[PermissionSet]` target (inaccessible, generic, or `file`-local enum/container) |
| `BP0002` | Error | Enum bit index exceeds selected mask width (`128`, `256`, or `512`) |
| `BP0003` | Error | Negative permission bit index |
| `BP0004` | Error | Duplicate permission bit index on two enum members |
| `BP0005` | Error | Duplicate permission scope string on two enum members |
| `BP0006` | Error | Invalid scope name (empty, whitespace, control characters, commas, or wildcards) |
| `BP0007` | Error | Unknown permission, scope, wildcard, or role reference in `Implies`, `[PermissionRole]`, `Inherits`, or `Denies` |
| `BP0008` | Error | Circular permission implication or role inheritance cycle |
| `BP0009` | Error | Duplicate `[PermissionRole]` name |
| `BP0010` | Error | Invalid C# identifier supplied to `MaskTypeName` |
| `BP0011` | Warning | `[PermissionRole]` directly references an `[Obsolete]` permission member |
