using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Tests.Fixtures;

public sealed class ThrowingPermissionCondition : IPermissionCondition<SmallAppPermissionMask, string>
{
   public bool IsSatisfied(
      in PermissionEvaluationRequest<SmallAppPermissionMask> request,
      SmallAppPermissionMask effectiveMask,
      string context)
      => throw new InvalidOperationException("Simulated ABAC condition failure.");
}
