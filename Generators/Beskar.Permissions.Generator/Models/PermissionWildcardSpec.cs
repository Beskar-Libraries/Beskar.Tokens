namespace Beskar.Permissions.Generator.Models;

internal readonly record struct PermissionWildcardSpec(
   string Pattern,
   string PropertyIdentifier,
   BitMask512Spec Mask);
