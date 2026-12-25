using Beskar.Permissions.Contracts.Primitives;

namespace Beskar.Tokens.Pipelines.Example.Security;

/// <summary>
/// Implemented by <c>Beskar.Pipelines</c> commands and queries that enforce compile-time
/// <see cref="PipelineDemoPermissionMask"/> bitmask authorization inside <see cref="PipelinePermissionStage{TRequest, TResponse}"/>.
/// </summary>
public interface IRequirePipelinePermissions
{
   /// <summary>Gets the compiled bitmask permissions required to execute this request.</summary>
   public PipelineDemoPermissionMask RequiredPermissions { get; }

   /// <summary>Gets the target tenant identifier isolated by this request.</summary>
   public string TargetTenantId { get; }

   /// <summary>Gets the hierarchical authorization scopes (for example organization and project) evaluated for this request.</summary>
   public PermissionScope[] ScopeHierarchy { get; }
}
