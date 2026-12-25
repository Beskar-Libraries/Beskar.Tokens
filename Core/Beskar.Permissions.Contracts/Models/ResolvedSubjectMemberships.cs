namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Effective transitive group/team identifiers and scoped role names resolved for a subject.
/// </summary>
public readonly record struct ResolvedSubjectMemberships(string[] GroupIds, string[] RoleNames)
{
   /// <summary>Gets an empty membership resolution with no groups or roles.</summary>
   public static ResolvedSubjectMemberships Empty => new([], []);
}
