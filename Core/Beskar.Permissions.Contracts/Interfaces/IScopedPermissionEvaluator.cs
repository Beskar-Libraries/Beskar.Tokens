using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Evaluates hierarchical, scoped permission requests combining compile-time catalogs, dynamic role overrides,
/// team/project group memberships, and per-user/per-group database permission overrides.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public interface IScopedPermissionEvaluator<TMask>
   where TMask : struct, IPermissionMask<TMask>
{
   /// <summary>Gets the underlying compile-time permission catalog.</summary>
   public IPermissionCatalog<TMask> Catalog { get; }

   /// <summary>Evaluates a scoped permission request across memberships, roles, overrides, and policy rules.</summary>
   public ValueTask<PermissionEvaluationResult<TMask>> EvaluateAsync(
      ScopedPermissionEvaluationRequest<TMask> request,
      CancellationToken ct = default);

   /// <summary>Evaluates a scoped permission request together with a contextual ABAC condition.</summary>
   public ValueTask<PermissionEvaluationResult<TMask>> EvaluateWithConditionAsync<TContext>(
      ScopedPermissionEvaluationRequest<TMask> request,
      TContext context,
      IPermissionCondition<TMask, TContext> condition,
      CancellationToken ct = default);
}
