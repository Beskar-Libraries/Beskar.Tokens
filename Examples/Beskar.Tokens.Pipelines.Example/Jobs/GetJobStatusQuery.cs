using System.Text.Json.Serialization;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.Pipelines.Example.Security;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Declarative <c>Beskar.Pipelines</c> query mapped to <c>GET /tenants/{tenantId}/projects/{projectId}/jobs/{jobId}</c>
/// requiring <see cref="PipelineDemoPermissionMask.JobsRead"/> (satisfied directly or via implication from <c>jobs:dispatch</c>).
/// </summary>
[Authorize]
[HttpEndpoint("GET", "/tenants/{tenantId}/projects/{projectId}/jobs/{jobId}")]
public sealed record GetJobStatusQuery(
   [property: FromRouteParam("tenantId")] string TenantId,
   [property: FromRouteParam("projectId")] string ProjectId,
   [property: FromRouteParam("jobId")] string JobId)
   : IQuery<PipelineResult<JobStatusResponse>>, IRequirePipelinePermissions
{
   /// <inheritdoc />
   [JsonIgnore]
   public PipelineDemoPermissionMask RequiredPermissions => PipelineDemoPermissionMask.JobsRead;

   /// <inheritdoc />
   [JsonIgnore]
   public string TargetTenantId => TenantId;

   /// <inheritdoc />
   [JsonIgnore]
   public PermissionScope[] ScopeHierarchy => PermissionScope.Chain(
      PermissionScope.Organization(TenantId),
      PermissionScope.Project(ProjectId));
}
