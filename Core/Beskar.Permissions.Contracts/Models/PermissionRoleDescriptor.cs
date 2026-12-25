namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Describes a compile-time named role declared via <c>[PermissionRole]</c>.
/// </summary>
/// <param name="Name">Canonical role name.</param>
/// <param name="Description">Optional human-readable description.</param>
public readonly record struct PermissionRoleDescriptor(
   string Name,
   string? Description);
