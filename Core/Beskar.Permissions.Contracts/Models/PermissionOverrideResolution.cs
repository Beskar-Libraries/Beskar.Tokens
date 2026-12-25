using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Aggregated runtime/database permission grants and explicit denies resolved for a subject and its groups across a scope hierarchy.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public readonly record struct PermissionOverrideResolution<TMask>(TMask AdditionalGrants, TMask ExplicitDenies)
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets an empty override resolution with no grants or denies.</summary>
   public static PermissionOverrideResolution<TMask> Empty => default;
}
