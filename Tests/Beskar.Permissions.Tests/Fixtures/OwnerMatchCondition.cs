using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Tests.Fixtures;

internal sealed class OwnerMatchCondition : IPermissionCondition<SmallAppPermissionMask, string>
{
   public bool IsSatisfied(in PermissionEvaluationRequest<SmallAppPermissionMask> request, SmallAppPermissionMask effectiveMask, string resourceOwnerId)
      => string.Equals(request.SubjectId, resourceOwnerId, StringComparison.Ordinal);
}
