using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Permissions;

/// <summary>
/// Zero-overhead no-op <see cref="IPermissionAuditObserver"/> used when audit observation is not configured.
/// </summary>
public sealed class NullPermissionAuditObserver : IPermissionAuditObserver
{
   /// <summary>Gets the shared singleton instance.</summary>
   public static NullPermissionAuditObserver Instance { get; } = new();

   private NullPermissionAuditObserver()
   {
   }

   /// <inheritdoc />
   public void OnEvaluated(in PermissionAuditEvent auditEvent)
   {
   }
}
