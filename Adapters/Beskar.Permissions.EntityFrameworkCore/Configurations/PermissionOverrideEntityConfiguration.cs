using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Permissions.EntityFrameworkCore.Configurations;

/// <summary>
/// EF Core entity configuration for <see cref="PermissionOverrideEntity"/>.
/// </summary>
public sealed class PermissionOverrideEntityConfiguration : IEntityTypeConfiguration<PermissionOverrideEntity>
{
   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<PermissionOverrideEntity> builder)
   {
      builder.Metadata.SetAnnotation("Relational:TableName", "PermissionOverrides");

      builder.HasKey(static e => e.KeyHash);

      builder.Property(static e => e.KeyHash).IsRequired().HasMaxLength(64).IsUnicode(false);
      builder.Property(static e => e.PermissionSet).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.TenantId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.PrincipalKind).IsRequired();
      builder.Property(static e => e.PrincipalId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.ScopeKey).IsRequired().HasMaxLength(128);

      builder.Property(static e => e.AllowMaskCompact).IsRequired().HasMaxLength(160);
      builder.Property(static e => e.DenyMaskCompact).IsRequired().HasMaxLength(160);
      builder.Property(static e => e.Reason).HasMaxLength(512);
      builder.Property(static e => e.UpdatedAtUtcTicks).IsRequired();
      builder.Property(static e => e.ExpiresAtUtcTicks);

      builder.HasIndex(static e => new { e.PermissionSet, e.TenantId, e.PrincipalKind, e.PrincipalId });
      builder.HasIndex(static e => new { e.TenantId, e.PrincipalKind, e.PrincipalId });
   }
}
