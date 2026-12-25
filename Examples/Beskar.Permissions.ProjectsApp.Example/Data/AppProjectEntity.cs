namespace Beskar.Permissions.ProjectsApp.Example.Data;

/// <summary>
/// Application project row persisted alongside <c>Beskar.Permissions</c> tables in SQLite.
/// </summary>
public sealed class AppProjectEntity
{
   /// <summary>Gets or sets the unique project identifier.</summary>
   public string ProjectId { get; set; } = string.Empty;

   /// <summary>Gets or sets the owning organization tenant identifier.</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the human-readable project name.</summary>
   public string Name { get; set; } = string.Empty;

   /// <summary>Gets or sets the project description.</summary>
   public string Description { get; set; } = string.Empty;
}
