using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Observer receiving non-sensitive audit notifications for permission authorization decisions.
/// </summary>
public interface IPermissionAuditObserver
{
   /// <summary>Records a permission evaluation decision.</summary>
   public void OnEvaluated(in PermissionAuditEvent auditEvent);
}
