using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Singleton query handler serving <see cref="GetJobStatusQuery"/> across HTTP and in-memory transports.
/// </summary>
[PipelineHandler(ServiceLifetime.Singleton)]
public sealed class GetJobStatusHandler(InMemoryJobStore store)
   : IQueryHandler<GetJobStatusQuery, PipelineResult<JobStatusResponse>>
{
   /// <inheritdoc />
   public ValueTask<PipelineResult<JobStatusResponse>> HandleAsync(
      GetJobStatusQuery query,
      PipelineContext context,
      CancellationToken ct)
   {
      if (!store.TryGet(query.TenantId, query.ProjectId, query.JobId, out var record) || record is null)
      {
         return ValueTask.FromResult(PipelineResult<JobStatusResponse>.Fail(
            PipelineError.NotFound("jobs.not_found", $"Job '{query.JobId}' was not found.")));
      }

      return ValueTask.FromResult(PipelineResult<JobStatusResponse>.Ok(new JobStatusResponse(
         record.JobId,
         record.TenantId,
         record.ProjectId,
         record.QueueName,
         record.Status,
         record.DispatchedBy,
         context.Transport.TransportName)));
   }
}
