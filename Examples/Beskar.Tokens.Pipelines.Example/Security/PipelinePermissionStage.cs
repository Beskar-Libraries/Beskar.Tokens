using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Attributes;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;

namespace Beskar.Tokens.Pipelines.Example.Security;

/// <summary>
/// Compile-time wired <c>Beskar.Pipelines</c> stage (Order 305, immediately after <c>AuthorizationStage</c>)
/// enforcing O(1) <c>Beskar.Permissions</c> bitmask checks, explicit denies, scope attenuation, and project/group overrides.
/// </summary>
[PipelineStage(305, RequiresInterface = typeof(IRequirePipelinePermissions), OnlyWhenFailureFactory = true, HonorAllowAnonymous = true)]
public sealed class PipelinePermissionStage<TRequest, TResponse>(
   IScopedPermissionEvaluator<PipelineDemoPermissionMask> evaluator)
   : IPipelineStage<TRequest, TResponse>
   where TRequest : IRequirePipelinePermissions
   where TResponse : IPipelineFailureFactory<TResponse>
{
   /// <inheritdoc />
   public async ValueTask<TResponse> ExecuteAsync<TNext>(
      TRequest request,
      PipelineContext context,
      TNext next,
      CancellationToken ct)
      where TNext : struct, IPipelineNext<TRequest, TResponse>
   {
      var decision = await evaluator.EvaluateAsync(
         context.Principal,
         request.RequiredPermissions,
         scopeHierarchy: request.ScopeHierarchy,
         targetTenantId: request.TargetTenantId,
         resource: context.RequestName,
         action: context.Transport.TransportName,
         ct: ct).ConfigureAwait(false);

      if (!decision.IsAllowed)
      {
         var reason = decision.DenyReason.ToFastString();
         var error = PipelineError.Forbidden(
            $"permissions.{reason}",
            $"Access denied ({reason}) for {context.RequestName}.");

         return TResponse.FromError(in error);
      }

      return await next.InvokeAsync(request, context, ct).ConfigureAwait(false);
   }
}
