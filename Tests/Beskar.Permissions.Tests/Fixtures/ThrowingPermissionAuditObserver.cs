using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Tests.Fixtures;

internal sealed class ThrowingPermissionAuditObserver : IPermissionAuditObserver
{
   public int InvocationCount { get; private set; }

   public void OnEvaluated(in PermissionAuditEvent auditEvent)
   {
      InvocationCount++;
      throw new InvalidOperationException("Observer boom");
   }
}
