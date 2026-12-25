namespace Beskar.Permissions.Contracts.Attributes;

/// <summary>
/// Configures metadata, wire scope name, explicit bit position, and compile-time implications for a permission enum member.
/// </summary>
[AttributeUsage(AttributeTargets.Field, AllowMultiple = false, Inherited = false)]
public sealed class PermissionAttribute : Attribute
{
   /// <summary>Initializes a new <see cref="PermissionAttribute"/>.</summary>
   public PermissionAttribute()
   {
   }

   /// <summary>Initializes a new <see cref="PermissionAttribute"/> with an explicit wire scope name.</summary>
   public PermissionAttribute(string name)
   {
      Name = name;
   }

   /// <summary>Gets or sets the canonical wire scope name (for example, <c>"orders:write"</c>).</summary>
   public string? Name { get; set; }

   /// <summary>Gets or sets an explicit 0-based bit index override (<c>-1</c> uses the enum member's numeric value).</summary>
   public int Bit { get; set; } = -1;

   /// <summary>Gets or sets an optional grouping category for documentation and UI discovery.</summary>
   public string? Category { get; set; }

   /// <summary>Gets or sets a concise human-readable description.</summary>
   public string? Description { get; set; }

   /// <summary>Gets or sets member names or scope names transitively implied whenever this permission is granted.</summary>
   public string[]? Implies { get; set; }
}
