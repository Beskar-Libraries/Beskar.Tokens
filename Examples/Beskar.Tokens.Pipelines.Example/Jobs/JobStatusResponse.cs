namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Response payload emitted by <see cref="GetJobStatusQuery"/>.
/// </summary>
public sealed record JobStatusResponse(
   string JobId,
   string TenantId,
   string ProjectId,
   string QueueName,
   string Status,
   string DispatchedBy,
   string Transport);
