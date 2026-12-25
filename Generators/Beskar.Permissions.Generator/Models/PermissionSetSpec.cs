using Beskar.Permissions.Generator.Helpers.Memory;

namespace Beskar.Permissions.Generator.Models;

internal readonly record struct PermissionSetSpec(
   string Namespace,
   string EnumName,
   string EnumGlobalTypeName,
   string HintFileName,
   string MaskTypeName,
   string CatalogTypeName,
   string ExtensionsTypeName,
   string AccessibilityKeyword,
   int BitWidth,
   bool GenerateJsonConverter,
   bool GenerateCatalog,
   bool HasAnyImplications,
   bool IsExhaustiveByteEnum,
   BitMask512Spec AllMask,
   SequenceArray<PermissionMemberSpec> Members,
   SequenceArray<PermissionWildcardSpec> Wildcards,
   SequenceArray<PermissionRoleSpec> Roles);
