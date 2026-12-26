using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

internal sealed class CapturingPermissionAuditObserver : IPermissionAuditObserver
{
   private readonly Lock _gate = new();
   private readonly List<PermissionAuditEvent> _events = [];

   public void OnEvaluated(in PermissionAuditEvent auditEvent)
   {
      lock (_gate)
      {
         _events.Add(auditEvent);
      }
   }

   public PermissionAuditEvent[] Snapshot()
   {
      lock (_gate)
      {
         return [.. _events];
      }
   }
}
