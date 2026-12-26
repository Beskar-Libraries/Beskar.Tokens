using Beskar.Permissions.Generator.Helpers.Memory;

namespace Beskar.Permissions.Generator.Models;

internal readonly record struct PermissionWildcardSpec(
   string Pattern,
   SequenceArray<string> Patterns,
   string PropertyIdentifier,
   BitMask512Spec Mask);
