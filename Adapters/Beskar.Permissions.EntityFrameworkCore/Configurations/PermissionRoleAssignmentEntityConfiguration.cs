using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Permissions.EntityFrameworkCore.Configurations;

/// <summary>
/// EF Core entity configuration for <see cref="PermissionRoleAssignmentEntity"/>.
/// </summary>
public sealed class PermissionRoleAssignmentEntityConfiguration : IEntityTypeConfiguration<PermissionRoleAssignmentEntity>
{
   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<PermissionRoleAssignmentEntity> builder)
   {
      builder.Metadata.SetAnnotation("Relational:TableName", "PermissionRoleAssignments");

      builder.HasKey(static e => e.KeyHash);

      builder.Property(static e => e.KeyHash).IsRequired().HasMaxLength(64).IsUnicode(false);
      builder.Property(static e => e.TenantId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.PrincipalKind).IsRequired();
      builder.Property(static e => e.PrincipalId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.ScopeKey).IsRequired().HasMaxLength(128);

      builder.Property(static e => e.RoleName).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.NormalizedRoleName).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.AssignedAtUtcTicks).IsRequired();
      builder.Property(static e => e.ExpiresAtUtcTicks);

      builder.HasIndex(static e => new { e.TenantId, e.PrincipalKind, e.PrincipalId, e.ScopeKey });
   }
}
