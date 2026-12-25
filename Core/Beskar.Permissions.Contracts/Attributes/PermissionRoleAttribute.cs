namespace Beskar.Permissions.Contracts.Attributes;

/// <summary>
/// Declares a compile-time named role mask on a <see cref="PermissionSetAttribute"/> enum with optional inheritance and exclusions.
/// </summary>
[AttributeUsage(AttributeTargets.Enum, AllowMultiple = true, Inherited = false)]
public sealed class PermissionRoleAttribute : Attribute
{
   /// <summary>Initializes a new <see cref="PermissionRoleAttribute"/>.</summary>
   public PermissionRoleAttribute(string name, params string[] permissions)
   {
      Name = name;
      Permissions = permissions;
   }

   /// <summary>Gets the canonical role name.</summary>
   public string Name { get; }

   /// <summary>Gets the granted permission member names, scope names, or wildcard patterns (such as <c>"orders:*"</c> or <c>"*"</c>).</summary>
   public string[] Permissions { get; }

   /// <summary>Gets or sets other declared role names whose permissions are inherited by this role.</summary>
   public string[]? Inherits { get; set; }

   /// <summary>Gets or sets permission member names, scope names, or wildcards explicitly subtracted after inheritance and implication expansion.</summary>
   public string[]? Denies { get; set; }

   /// <summary>Gets or sets a human-readable role description.</summary>
   public string? Description { get; set; }
}
