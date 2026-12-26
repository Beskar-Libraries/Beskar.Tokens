using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore;

/// <summary>
/// Ready-to-use <see cref="DbContext"/> hosting all <c>Beskar.Permissions</c> tables
/// (roles, groups, memberships, role assignments, overrides, and persisted step-up MFA elevations).
/// </summary>
public class BeskarPermissionsDbContext : DbContext
{
   /// <summary>Initializes a new <see cref="BeskarPermissionsDbContext"/>.</summary>
   public BeskarPermissionsDbContext(DbContextOptions<BeskarPermissionsDbContext> options)
      : base(options)
   {
   }

   /// <summary>Initializes a derived <see cref="BeskarPermissionsDbContext"/> with subclass-typed options.</summary>
   protected BeskarPermissionsDbContext(DbContextOptions options)
      : base(options)
   {
   }
   /// <summary>Gets the dynamic and tenant-overridden role definitions set.</summary>
   public DbSet<PermissionRoleEntity> PermissionRoles => Set<PermissionRoleEntity>();

   /// <summary>Gets the teams, security groups, and project groups set.</summary>
   public DbSet<PermissionGroupEntity> PermissionGroups => Set<PermissionGroupEntity>();

   /// <summary>Gets the subject group memberships set.</summary>
   public DbSet<PermissionGroupMemberEntity> PermissionGroupMembers => Set<PermissionGroupMemberEntity>();

   /// <summary>Gets the scoped subject and group role assignments set.</summary>
   public DbSet<PermissionRoleAssignmentEntity> PermissionRoleAssignments => Set<PermissionRoleAssignmentEntity>();

   /// <summary>Gets the per-subject and per-group runtime permission bitmask overrides set.</summary>
   public DbSet<PermissionOverrideEntity> PermissionOverrides => Set<PermissionOverrideEntity>();

   /// <summary>Gets the server-side step-up MFA elevation windows set.</summary>
   public DbSet<MfaElevationEntity> MfaElevations => Set<MfaElevationEntity>();

   /// <inheritdoc />
   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      base.OnModelCreating(modelBuilder);
      modelBuilder.ApplyBeskarPermissionsModel();
   }
}
