using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Permissions.EntityFrameworkCore.Configurations;

/// <summary>
/// EF Core entity configuration for <see cref="PermissionRoleEntity"/>.
/// </summary>
public sealed class PermissionRoleEntityConfiguration : IEntityTypeConfiguration<PermissionRoleEntity>
{
   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<PermissionRoleEntity> builder)
   {
      builder.Metadata.SetAnnotation("Relational:TableName", "PermissionRoles");

      builder.HasKey(static e => e.KeyHash);

      builder.Property(static e => e.KeyHash).IsRequired().HasMaxLength(64).IsUnicode(false);
      builder.Property(static e => e.PermissionSet).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.TenantId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.RoleName).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.NormalizedRoleName).IsRequired().HasMaxLength(128);

      builder.Property(static e => e.AllowMaskCompact).IsRequired().HasMaxLength(160);
      builder.Property(static e => e.DenyMaskCompact).IsRequired().HasMaxLength(160);
      builder.Property(static e => e.UpdatedAtUtcTicks).IsRequired();

      builder.HasIndex(static e => new { e.PermissionSet, e.TenantId });
   }
}
