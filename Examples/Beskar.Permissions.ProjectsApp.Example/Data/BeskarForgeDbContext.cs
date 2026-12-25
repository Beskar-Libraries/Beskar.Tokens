using Beskar.Permissions.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.ProjectsApp.Example.Data;

/// <summary>
/// Application <see cref="DbContext"/> hosting users, projects, and the embedded <c>Beskar.Permissions</c> EF Core tables.
/// </summary>
public sealed class BeskarForgeDbContext(DbContextOptions<BeskarForgeDbContext> options) : DbContext(options)
{
   /// <summary>Gets the application users set.</summary>
   public DbSet<AppUserEntity> Users => Set<AppUserEntity>();

   /// <summary>Gets the application projects set.</summary>
   public DbSet<AppProjectEntity> Projects => Set<AppProjectEntity>();

   /// <inheritdoc />
   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      base.OnModelCreating(modelBuilder);

      modelBuilder.Entity<AppUserEntity>(static b =>
      {
         b.HasKey(static u => u.UserId);
         b.Property(static u => u.UserId).HasMaxLength(128);
         b.Property(static u => u.TenantId).IsRequired().HasMaxLength(128);
         b.Property(static u => u.DisplayName).IsRequired().HasMaxLength(200);
         b.Property(static u => u.Email).IsRequired().HasMaxLength(256);
      });

      modelBuilder.Entity<AppProjectEntity>(static b =>
      {
         b.HasKey(static p => p.ProjectId);
         b.Property(static p => p.ProjectId).HasMaxLength(128);
         b.Property(static p => p.TenantId).IsRequired().HasMaxLength(128);
         b.Property(static p => p.Name).IsRequired().HasMaxLength(200);
         b.Property(static p => p.Description).HasMaxLength(500);
      });

      modelBuilder.ApplyBeskarPermissionsModel();
   }
}
