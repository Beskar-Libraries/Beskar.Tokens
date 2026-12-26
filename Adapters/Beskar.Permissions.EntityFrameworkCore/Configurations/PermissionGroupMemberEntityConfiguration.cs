using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Permissions.EntityFrameworkCore.Configurations;

/// <summary>
/// EF Core entity configuration for <see cref="PermissionGroupMemberEntity"/>.
/// </summary>
public sealed class PermissionGroupMemberEntityConfiguration : IEntityTypeConfiguration<PermissionGroupMemberEntity>
{
   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<PermissionGroupMemberEntity> builder)
   {
      builder.Metadata.SetAnnotation("Relational:TableName", "PermissionGroupMembers");

      builder.HasKey(static e => e.KeyHash);

      builder.Property(static e => e.KeyHash).IsRequired().HasMaxLength(64).IsUnicode(false);
      builder.Property(static e => e.TenantId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.GroupId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.SubjectId).IsRequired().HasMaxLength(128);

      builder.Property(static e => e.AddedAtUtcTicks).IsRequired();
      builder.Property(static e => e.ExpiresAtUtcTicks);

      builder.HasIndex(static e => new { e.TenantId, e.SubjectId });
      builder.HasIndex(static e => new { e.TenantId, e.GroupId });
   }
}
