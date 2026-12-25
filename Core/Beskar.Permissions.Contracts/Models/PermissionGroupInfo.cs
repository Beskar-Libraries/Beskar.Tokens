using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Metadata describing a team, security group, or project-local group in <see cref="Interfaces.IPermissionMembershipStore"/>.
/// </summary>
public sealed record PermissionGroupInfo(
   string GroupId,
   string DisplayName,
   string? TenantId,
   PermissionScope Scope,
   string? ParentGroupId,
   DateTimeOffset CreatedAtUtc);
