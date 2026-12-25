using System.Text.Json.Serialization;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.Pipelines.Example.Security;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Declarative high-privilege <c>Beskar.Pipelines</c> command mapped to <c>POST /tenants/{tenantId}/cluster/shutdown</c>
/// requiring <see cref="PipelineDemoPermissionMask.ClusterShutdown"/>.
/// </summary>
[Authorize]
[HttpEndpoint("POST", "/tenants/{tenantId}/cluster/shutdown")]
public sealed record ShutdownClusterCommand(
   [property: FromRouteParam("tenantId")] string TenantId,
   string Reason)
   : ICommand<PipelineResult<ClusterShutdownResponse>>, IRequirePipelinePermissions
{
   /// <inheritdoc />
   [JsonIgnore]
   public PipelineDemoPermissionMask RequiredPermissions => PipelineDemoPermissionMask.ClusterShutdown;

   /// <inheritdoc />
   [JsonIgnore]
   public string TargetTenantId => TenantId;

   /// <inheritdoc />
   [JsonIgnore]
   public PermissionScope[] ScopeHierarchy => PermissionScope.Chain(PermissionScope.Organization(TenantId));
}
