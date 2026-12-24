using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Permissions.Contracts.Enums;

/// <summary>
/// Distinguishes whether a role assignment or permission override targets an individual subject (user/service) or a group/team.
/// </summary>
[FastEnum]
public enum PermissionPrincipalKind : byte
{
   /// <summary>An individual authenticated subject (user or service principal).</summary>
   Subject = 0,

   /// <summary>A team, project group, or security group whose members inherit its roles and overrides.</summary>
   Group = 1
}
