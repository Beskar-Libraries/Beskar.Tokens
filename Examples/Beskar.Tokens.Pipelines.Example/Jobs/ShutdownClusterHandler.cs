using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Singleton handler for <see cref="ShutdownClusterCommand"/>.
/// </summary>
[PipelineHandler(ServiceLifetime.Singleton)]
public sealed class ShutdownClusterHandler
   : ICommandHandler<ShutdownClusterCommand, PipelineResult<ClusterShutdownResponse>>
{
   /// <inheritdoc />
   public ValueTask<PipelineResult<ClusterShutdownResponse>> HandleAsync(
      ShutdownClusterCommand command,
      PipelineContext context,
      CancellationToken ct)
      => ValueTask.FromResult(PipelineResult<ClusterShutdownResponse>.Ok(
         new ClusterShutdownResponse(command.TenantId, context.UserId, command.Reason)));
}
