using Beskar.Permissions.EntityFrameworkCore.Configurations;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore;

/// <summary>
/// C# 14 <see cref="ModelBuilder"/> extensions for embedding <c>Beskar.Permissions</c> tables into any application <see cref="DbContext"/>.
/// </summary>
public static class BeskarPermissionsModelBuilderExtensions
{
   extension(ModelBuilder modelBuilder)
   {
      /// <summary>Applies all <c>Beskar.Permissions</c> EF Core entity configurations to <paramref name="modelBuilder"/>.</summary>
      public ModelBuilder ApplyBeskarPermissionsModel()
      {
         ArgumentNullException.ThrowIfNull(modelBuilder);

         modelBuilder.ApplyConfiguration(new PermissionRoleEntityConfiguration());
         modelBuilder.ApplyConfiguration(new PermissionGroupEntityConfiguration());
         modelBuilder.ApplyConfiguration(new PermissionGroupMemberEntityConfiguration());
         modelBuilder.ApplyConfiguration(new PermissionRoleAssignmentEntityConfiguration());
         modelBuilder.ApplyConfiguration(new PermissionOverrideEntityConfiguration());
         modelBuilder.ApplyConfiguration(new MfaElevationEntityConfiguration());

         return modelBuilder;
      }
   }
}
