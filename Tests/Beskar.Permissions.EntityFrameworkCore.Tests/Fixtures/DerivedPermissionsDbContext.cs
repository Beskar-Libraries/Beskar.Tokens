using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

public sealed class DerivedPermissionsDbContext(DbContextOptions<DerivedPermissionsDbContext> options)
   : BeskarPermissionsDbContext(options)
{
   public DbSet<HostProjectRecord> Projects => Set<HostProjectRecord>();

   protected override void OnModelCreating(ModelBuilder modelBuilder)
   {
      base.OnModelCreating(modelBuilder);

      modelBuilder.Entity<HostProjectRecord>(static b =>
      {
         b.HasKey(static p => p.Id);
         b.Property(static p => p.Name).IsRequired().HasMaxLength(128);
      });
   }
}
