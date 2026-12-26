using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Tests.Fixtures;

public sealed class CapturingPermissionAuditObserver : IPermissionAuditObserver
{
   public List<PermissionAuditEvent> Events { get; } = [];

   public void OnEvaluated(in PermissionAuditEvent auditEvent)
      => Events.Add(auditEvent);
}
