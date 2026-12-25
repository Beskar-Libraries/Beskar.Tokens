namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Describes a single compile-time permission member in a generated permission catalog.
/// </summary>
/// <param name="BitIndex">0-based bit index inside the underlying bitmask.</param>
/// <param name="MemberName">C# enum member identifier.</param>
/// <param name="ScopeName">Canonical wire scope name (for example, <c>"orders:write"</c>).</param>
/// <param name="Category">Optional grouping category.</param>
/// <param name="Description">Optional human-readable description.</param>
/// <param name="IsDeprecated">Whether the permission member is marked <c>[Obsolete]</c>.</param>
public readonly record struct PermissionDescriptor(
   int BitIndex,
   string MemberName,
   string ScopeName,
   string? Category,
   string? Description,
   bool IsDeprecated);
