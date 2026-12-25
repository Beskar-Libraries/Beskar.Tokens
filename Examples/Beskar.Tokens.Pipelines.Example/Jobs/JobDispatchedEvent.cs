using Beskar.Pipelines.Contracts.Interfaces;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Domain event published whenever a pipeline job is dispatched.
/// </summary>
public sealed record JobDispatchedEvent(
   string JobId,
   string TenantId,
   string ProjectId,
   string QueueName) : IEvent;
