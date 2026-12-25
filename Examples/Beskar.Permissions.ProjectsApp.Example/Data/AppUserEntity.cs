namespace Beskar.Permissions.ProjectsApp.Example.Data;

/// <summary>
/// Application user row persisted alongside <c>Beskar.Permissions</c> tables in SQLite.
/// </summary>
public sealed class AppUserEntity
{
   /// <summary>Gets or sets the unique user identifier.</summary>
   public string UserId { get; set; } = string.Empty;

   /// <summary>Gets or sets the organization tenant identifier.</summary>
   public string TenantId { get; set; } = string.Empty;

   /// <summary>Gets or sets the display name.</summary>
   public string DisplayName { get; set; } = string.Empty;

   /// <summary>Gets or sets the user email address.</summary>
   public string Email { get; set; } = string.Empty;
}
