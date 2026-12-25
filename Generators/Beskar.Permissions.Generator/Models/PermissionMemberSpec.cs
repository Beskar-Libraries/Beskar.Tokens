namespace Beskar.Permissions.Generator.Models;

internal readonly record struct PermissionMemberSpec(
   int BitIndex,
   string MemberName,
   string EnumMemberExpression,
   string PropertyIdentifier,
   string ScopeName,
   string? Category,
   string? Description,
   bool IsDeprecated,
   BitMask512Spec ImpliedClosure);
