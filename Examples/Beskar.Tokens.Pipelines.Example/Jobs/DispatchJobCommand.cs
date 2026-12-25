using System.Text.Json.Serialization;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.Pipelines.Example.Security;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Declarative <c>Beskar.Pipelines</c> command mapped to <c>POST /tenants/{tenantId}/projects/{projectId}/jobs</c>
/// protected by authentication, O(1) bitmask permissions, validation, rate limiting, and idempotency.
/// </summary>
[Authorize]
[RateLimit("jobs", 30, 60)]
[Idempotent(300)]
[HttpEndpoint("POST", "/tenants/{tenantId}/projects/{projectId}/jobs", SuccessStatusCode = 201)]
public sealed record DispatchJobCommand(
   [property: FromRouteParam("tenantId")] string TenantId,
   [property: FromRouteParam("projectId")] string ProjectId,
   string QueueName,
   string Payload)
   : ICommand<PipelineResult<JobDispatchedResponse>>, IValidatable, IRequirePipelinePermissions
{
   /// <inheritdoc />
   [JsonIgnore]
   public PipelineDemoPermissionMask RequiredPermissions => PipelineDemoPermissionMask.JobsDispatch;

   /// <inheritdoc />
   [JsonIgnore]
   public string TargetTenantId => TenantId;

   /// <inheritdoc />
   [JsonIgnore]
   public PermissionScope[] ScopeHierarchy => PermissionScope.Chain(
      PermissionScope.Organization(TenantId),
      PermissionScope.Project(ProjectId));

   /// <inheritdoc />
   public bool TryValidate(IPipelineLocalizer localizer, string language, out PipelineError error)
   {
      if (string.IsNullOrWhiteSpace(QueueName) || string.IsNullOrWhiteSpace(Payload))
      {
         error = PipelineError.Validation("jobs.invalid_payload", "QueueName and Payload are required.");
         return false;
      }

      error = default;
      return true;
   }
}
