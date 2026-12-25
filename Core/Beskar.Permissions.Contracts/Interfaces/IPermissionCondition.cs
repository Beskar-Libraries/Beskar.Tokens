using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Contextual attribute-based access control (ABAC) predicate evaluated alongside an O(1) bitmask check.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
/// <typeparam name="TContext">The resource or request context type.</typeparam>
public interface IPermissionCondition<TMask, in TContext>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Evaluates whether the caller is permitted to access <paramref name="context"/>.</summary>
   public bool IsSatisfied(in PermissionEvaluationRequest<TMask> request, TMask effectiveMask, TContext context);
}
