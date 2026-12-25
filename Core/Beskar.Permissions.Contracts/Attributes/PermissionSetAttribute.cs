using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.Contracts.Attributes;

/// <summary>
/// Marks an enum for compile-time bitmask RBAC code generation onto <c>Beskar.Memory.Flags.Flags128</c> or <c>Flags256</c>.
/// </summary>
[AttributeUsage(AttributeTargets.Enum, AllowMultiple = false, Inherited = false)]
public sealed class PermissionSetAttribute : Attribute
{
   /// <summary>Gets or sets the target bitmask storage width.</summary>
   public PermissionMaskWidth Width { get; set; } = PermissionMaskWidth.Auto;

   /// <summary>Gets or sets an optional scope prefix prepended to generated wire scope names (for example, <c>"app"</c>).</summary>
   public string? Prefix { get; set; }

   /// <summary>Gets or sets an optional custom type name for the generated mask struct. Defaults to <c>&lt;EnumName&gt;Mask</c>.</summary>
   public string? MaskTypeName { get; set; }

   /// <summary>Gets or sets whether a reflection-free <c>System.Text.Json</c> converter is generated.</summary>
   public bool GenerateJsonConverter { get; set; } = true;

   /// <summary>Gets or sets whether a runtime catalog and role registry implementation are generated.</summary>
   public bool GenerateCatalog { get; set; } = true;
}
