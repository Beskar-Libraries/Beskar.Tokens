namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Stored pipeline job execution record.
/// </summary>
public sealed record JobRecord(
   string JobId,
   string TenantId,
   string ProjectId,
   string QueueName,
   string Payload,
   string DispatchedBy,
   string Status,
   DateTimeOffset CreatedAtUtc);
