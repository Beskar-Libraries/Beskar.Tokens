using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Observer sink receiving non-sensitive security audit events from <c>Beskar.Tokens</c> services.
/// </summary>
public interface ITokenAuditSink
{
   /// <summary>Records a security lifecycle event.</summary>
   public void Record(in TokenAuditEvent auditEvent);
}
