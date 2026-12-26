using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Beskar.Permissions.EntityFrameworkCore.Configurations;

/// <summary>
/// Entity Framework Core fluent configuration for <see cref="MfaElevationEntity"/>.
/// </summary>
public sealed class MfaElevationEntityConfiguration : IEntityTypeConfiguration<MfaElevationEntity>
{
   /// <inheritdoc />
   public void Configure(EntityTypeBuilder<MfaElevationEntity> builder)
   {
      builder.Metadata.SetAnnotation("Relational:TableName", "MfaElevations");

      builder.HasKey(static e => e.KeyHash);

      builder.Property(static e => e.KeyHash).IsRequired().HasMaxLength(64).IsUnicode(false);
      builder.Property(static e => e.TenantId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.SubjectId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.SessionId).IsRequired().HasMaxLength(128);
      builder.Property(static e => e.ScopeKey).IsRequired().HasMaxLength(128);

      builder.Property(static e => e.Method).HasMaxLength(64);
      builder.Property(static e => e.VerifiedAtUtcTicks).IsRequired();
      builder.Property(static e => e.ExpiresAtUtcTicks).IsRequired().IsConcurrencyToken();

      builder.HasIndex(static e => new { e.TenantId, e.SubjectId, e.ExpiresAtUtcTicks });
      builder.HasIndex(static e => e.ExpiresAtUtcTicks);
   }
}
