using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Compile-time generated permission metadata, implication closure, wildcard expansion, and role catalog.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public interface IPermissionCatalog<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets the mask containing every defined permission bit in this set.</summary>
   public TMask All { get; }

   /// <summary>Gets all defined permission descriptors ordered by bit index.</summary>
   public IReadOnlyList<PermissionDescriptor> Permissions { get; }

   /// <summary>Gets all compile-time declared role descriptors.</summary>
   public IReadOnlyList<PermissionRoleDescriptor> Roles { get; }

   /// <summary>Expands all compile-time transitive permission implications on <paramref name="mask"/>.</summary>
   public TMask ExpandImplications(TMask mask);

   /// <summary>Parses a single canonical scope name or wildcard (such as <c>"orders:*"</c> or <c>"*"</c>) into a permission mask.</summary>
   public bool TryParseScope(ReadOnlySpan<char> scope, out TMask mask);

   /// <summary>Parses a delimited list of scope names and wildcards (for example, OAuth2 space-separated scopes) into a combined mask.</summary>
   public bool TryParseScopes(ReadOnlySpan<char> delimitedScopes, out TMask mask, char separator = ' ', bool ignoreUnknown = false);

   /// <summary>Resolves a compile-time declared role name into its precomputed bitmask.</summary>
   public bool TryGetRoleMask(ReadOnlySpan<char> roleName, out TMask mask);

   /// <summary>
   /// Resolves a compile-time declared role name into its unexpanded direct grant bitmask (minus the role's own explicit denies)
   /// so runtime policy evaluation can apply explicit denies prior to implication expansion.
   /// </summary>
   public bool TryGetRoleDirectMask(ReadOnlySpan<char> roleName, out TMask directMask);

   /// <summary>Resolves a compile-time declared role name into its precomputed explicit deny bitmask.</summary>
   public bool TryGetRoleDenyMask(ReadOnlySpan<char> roleName, out TMask denyMask);

   /// <summary>Resolves the compile-time <see cref="PermissionDescriptor"/> for <paramref name="bitIndex"/> in O(1) time.</summary>
   public bool TryGetDescriptor(int bitIndex, out PermissionDescriptor descriptor);

   /// <summary>Formats all set bits in <paramref name="mask"/> as canonical scope names separated by <paramref name="separator"/>.</summary>
   public bool TryFormatScopes(TMask mask, Span<char> destination, out int charsWritten, char separator = ' ');

   /// <summary>Formats all set bits in <paramref name="mask"/> as a canonical scope string.</summary>
   public string FormatScopes(TMask mask, char separator = ' ');
}
