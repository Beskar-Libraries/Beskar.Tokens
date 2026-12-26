using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Permissions.EntityFrameworkCore.Configurations;

/// <summary>
/// EF Core entity configuration for <see cref="PermissionGroupEntity"/>.
/// </summary>
public sealed class PermissionGroupEntityConfiguration : IEntityTypeConfiguration<PermissionGroupEntity>
{
   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<PermissionGroupEntity> builder)
   {
      builder.Metadata.SetAnnotation("Relational:TableName", "PermissionGroups");

      builder.HasKey(static e => e.KeyHash);

      builder.Property(static e => e.KeyHash).IsRequired().HasMaxLength(64).IsUnicode(false);
      builder.Property(static e => e.TenantId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.GroupId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.DisplayName).IsRequired().HasMaxLength(256);

      builder.Property(static e => e.ScopeKey).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.ParentGroupId).HasMaxLength(128);
      builder.Property(static e => e.CreatedAtUtcTicks).IsRequired();

      builder.HasIndex(static e => new { e.TenantId, e.ScopeKey });
      builder.HasIndex(static e => new { e.TenantId, e.ParentGroupId });
   }
}
