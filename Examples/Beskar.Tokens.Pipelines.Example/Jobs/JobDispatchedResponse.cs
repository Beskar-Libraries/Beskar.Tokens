namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Response payload emitted by <see cref="DispatchJobCommand"/>.
/// </summary>
public sealed record JobDispatchedResponse(
   string JobId,
   string TenantId,
   string ProjectId,
   string QueueName,
   string DispatchedBy,
   string CorrelationId);
