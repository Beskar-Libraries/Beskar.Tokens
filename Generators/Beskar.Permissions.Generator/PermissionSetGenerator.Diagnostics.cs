using Microsoft.CodeAnalysis;

namespace Beskar.Permissions.Generator;

public sealed partial class PermissionSetGenerator
{
   private const string DiagnosticCategory = "Beskar.Permissions";

   internal static readonly DiagnosticDescriptor InvalidTargetType = new(
      id: "BP0001",
      title: "Invalid [PermissionSet] target",
      messageFormat: "Type '{0}' cannot be decorated with [PermissionSet]: {1}",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor BitIndexExceedsCapacity = new(
      id: "BP0002",
      title: "Permission bit index exceeds mask capacity",
      messageFormat: "Permission '{0}.{1}' has bit index {2}, which exceeds the maximum capacity of {3} bits",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor NegativeBitIndex = new(
      id: "BP0003",
      title: "Negative permission bit index",
      messageFormat: "Permission '{0}.{1}' has negative bit index {2}. Permission bit indices must be >= 0.",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor DuplicateBitIndex = new(
      id: "BP0004",
      title: "Duplicate permission bit index",
      messageFormat: "Permission '{0}.{1}' uses bit index {2}, which is already assigned to '{3}'",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor DuplicateScopeName = new(
      id: "BP0005",
      title: "Duplicate permission scope name",
      messageFormat: "Permission '{0}.{1}' maps to scope name '{2}', which conflicts with '{3}'",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidScopeName = new(
      id: "BP0006",
      title: "Invalid permission scope name",
      messageFormat: "Permission '{0}.{1}' has invalid scope name '{2}'. Scope names must be non-empty and cannot contain whitespace, control characters, commas, or wildcards.",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor UnknownPermissionOrRoleReference = new(
      id: "BP0007",
      title: "Unknown permission or role reference",
      messageFormat: "Reference '{0}' on '{1}' does not match any defined permission, scope, wildcard, or role in '{2}'",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor CircularReferenceDetected = new(
      id: "BP0008",
      title: "Circular permission implication or role inheritance",
      messageFormat: "Circular {0} cycle detected involving '{1}' on permission set '{2}'",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor DuplicateRoleName = new(
      id: "BP0009",
      title: "Duplicate [PermissionRole] name",
      messageFormat: "Role '{0}' is declared more than once on permission set '{1}'",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidMaskTypeName = new(
      id: "BP0010",
      title: "Invalid MaskTypeName",
      messageFormat: "MaskTypeName '{0}' on permission set '{1}' is not a valid C# identifier",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor DeprecatedPermissionInRole = new(
      id: "BP0011",
      title: "Deprecated permission referenced in role",
      messageFormat: "Role '{0}' on permission set '{1}' directly references deprecated permission '{2}'",
      category: DiagnosticCategory,
      defaultSeverity: DiagnosticSeverity.Warning,
      isEnabledByDefault: true);

   internal static readonly Dictionary<string, DiagnosticDescriptor> DiagnosticDescriptors = new(StringComparer.Ordinal)
   {
      [InvalidTargetType.Id] = InvalidTargetType,
      [BitIndexExceedsCapacity.Id] = BitIndexExceedsCapacity,
      [NegativeBitIndex.Id] = NegativeBitIndex,
      [DuplicateBitIndex.Id] = DuplicateBitIndex,
      [DuplicateScopeName.Id] = DuplicateScopeName,
      [InvalidScopeName.Id] = InvalidScopeName,
      [UnknownPermissionOrRoleReference.Id] = UnknownPermissionOrRoleReference,
      [CircularReferenceDetected.Id] = CircularReferenceDetected,
      [DuplicateRoleName.Id] = DuplicateRoleName,
      [InvalidMaskTypeName.Id] = InvalidMaskTypeName,
      [DeprecatedPermissionInRole.Id] = DeprecatedPermissionInRole
   };
}
