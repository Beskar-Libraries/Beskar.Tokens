namespace Beskar.Permissions.Generator.Models;

internal readonly record struct PermissionRoleSpec(
   string Name,
   string PropertyIdentifier,
   string? DenyPropertyIdentifier,
   string? Description,
   BitMask512Spec Mask,
   BitMask512Spec DirectMask,
   BitMask512Spec DenyMask);
