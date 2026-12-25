namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Response payload emitted by <see cref="ShutdownClusterCommand"/>.
/// </summary>
public sealed record ClusterShutdownResponse(
   string TenantId,
   string InitiatedBy,
   string Reason);
