using System.Globalization;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Handles <see cref="DispatchJobCommand"/>, stores the job record, and publishes <see cref="JobDispatchedEvent"/>.
/// </summary>
public sealed class DispatchJobHandler(
   InMemoryJobStore store,
   IPipelineDispatcher dispatcher,
   TimeProvider timeProvider)
   : ICommandHandler<DispatchJobCommand, PipelineResult<JobDispatchedResponse>>
{
   private static long _sequence;

   /// <inheritdoc />
   public async ValueTask<PipelineResult<JobDispatchedResponse>> HandleAsync(
      DispatchJobCommand command,
      PipelineContext context,
      CancellationToken ct)
   {
      var seq = Interlocked.Increment(ref _sequence);
      var jobId = string.Create(CultureInfo.InvariantCulture, $"job-{seq:D4}");

      var record = new JobRecord(
         jobId,
         command.TenantId,
         command.ProjectId,
         command.QueueName,
         command.Payload,
         context.UserId,
         "Queued",
         timeProvider.GetUtcNow());

      store.Add(record);

      await dispatcher.PublishAsync(
         new JobDispatchedEvent(jobId, command.TenantId, command.ProjectId, command.QueueName),
         context,
         ct).ConfigureAwait(false);

      return PipelineResult<JobDispatchedResponse>.Ok(new JobDispatchedResponse(
         jobId,
         command.TenantId,
         command.ProjectId,
         command.QueueName,
         context.UserId,
         context.CorrelationId));
   }
}
