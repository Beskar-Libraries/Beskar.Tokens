# Entity Framework Core Adapter (`Beskar.Permissions.EntityFrameworkCore`)

`Beskar.Permissions.EntityFrameworkCore` persists dynamic role deviations, teams/nested groups, memberships, role assignments, per-subject and per-group JIT overrides, and step-up MFA elevation windows across any EF Core relational provider (SQLite, PostgreSQL, SQL Server).

## Schema & `DbContext` Integration

Either use `BeskarPermissionsDbContext` directly or embed the model into your application's `DbContext` via `modelBuilder.ApplyBeskarPermissionsModel()`:

```csharp
public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
   public DbSet<ProjectEntity> Projects => Set<ProjectEntity>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      base.OnModelCreating(modelBuilder);
      modelBuilder.ApplyBeskarPermissionsModel();
   }
}
```

### Persisted Tables (6 Entities)

| Entity | Responsibility |
| :--- | :--- |
| `PermissionRoleEntity` | Runtime / tenant-specific role grant and explicit-deny bitmasks overriding compile-time `[PermissionRole]` defaults |
| `PermissionGroupEntity` | Organization teams, nested parent/child groups, and project-local groups bound to a `PermissionScope` |
| `PermissionGroupMemberEntity` | Subject memberships in groups with optional `ExpiresAtUtcTicks` |
| `PermissionRoleAssignmentEntity` | Scoped role bindings for subjects and groups with optional expiration |
| `PermissionOverrideEntity` | Per-subject and per-group additive grants and explicit denies with optional JIT expiry and audit `Reason` |
| `MfaElevationEntity` | Server-side step-up MFA elevation windows scoped by tenant, subject, session, and `PermissionScope` |

## Dependency Injection Setup

Register an `IDbContextFactory<TDbContext>` and wire each modular `[PermissionSet]` domain:

```csharp
builder.Services.AddDbContextFactory<AppDbContext>(o => o.UseSqlite(connectionString));

builder.Services.AddBeskarPermissionSetEntityFrameworkCore<OrgPermissionMask, OrgPermissionCatalog, AppDbContext>(
   permissionSetName: "Org",
   auditAllowedChecks: true);

builder.Services.AddBeskarPermissionSetEntityFrameworkCore<ProjectPermissionMask, ProjectPermissionCatalog, AppDbContext>(
   permissionSetName: "Project",
   auditAllowedChecks: true);
```

Each call registers:
- Shared `EfCorePermissionMembershipStore<TDbContext>` as `IPermissionMembershipStore`.
- Shared `EfCoreMfaElevationStore<TDbContext>` as `IMfaElevationStore`.
- Domain-specific `EfCoreRolePermissionStore<TMask, TDbContext>` (`IRolePermissionStore<TMask>`) and `EfCoreSubjectPermissionOverrideStore<TMask, TDbContext>` (`ISubjectPermissionOverrideStore<TMask>`), partitioned by `permissionSetName` and automatically registered as `IPermissionGroupDeletionHandler`s so `DeleteGroupAsync` atomically removes orphaned overrides, synchronizes against concurrent override writes, and bumps `Revision`.
- `PermissionPolicyEngine<TMask>` and `ScopedPermissionEvaluator<TMask>`.

## Pruning Expired Step-Up MFA Elevations

Run `PruneExpiredAsync(CancellationToken)` periodically from a background worker to delete expired `MfaElevationEntity` rows:

```csharp
var prunedCount = await efMfaElevationStore.PruneExpiredAsync(ct);
```

## Collation, Concurrency & Timezone Safety

Every table uses a fixed-width 64-character lowercase ASCII SHA-256 ordinal primary key (`KeyHash`, `varchar(64)`) derived from its natural key columns via `PermissionEntityKeyHash`, keeping clustered primary keys well within SQL Server's 900-byte index limit and allowing case-variant tenant, subject, session, and scope keys to coexist cleanly under case-insensitive collations. Role-name normalization preserves full `StringComparison.OrdinalIgnoreCase` parity across BMP and non-BMP Unicode scripts (including Unicode 16 scripts), and all EF Core stores perform post-query `StringComparison.Ordinal` verification. `ResolveMembershipsAsync` re-verifies unmapped direct and parent group links against concurrent `DeleteGroupAsync` calls so deleted scoped groups never leak into unrelated scopes. All expiration and creation timestamps are stored as UTC ticks (`long`) driven by injected `TimeProvider`.
