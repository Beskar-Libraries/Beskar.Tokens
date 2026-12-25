using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Local event handler receiving <see cref="JobDispatchedEvent"/> publications from <see cref="DispatchJobHandler"/>.
/// </summary>
[PipelineHandler(ServiceLifetime.Singleton)]
public sealed class JobDispatchedEventHandler(InMemoryJobStore store) : IEventHandler<JobDispatchedEvent>
{
   /// <inheritdoc />
   public ValueTask HandleAsync(JobDispatchedEvent domainEvent, PipelineContext context, CancellationToken ct)
   {
      store.RecordEvent();
      return ValueTask.CompletedTask;
   }
}
