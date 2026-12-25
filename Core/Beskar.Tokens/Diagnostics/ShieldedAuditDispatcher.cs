using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Diagnostics;

/// <summary>
/// Dispatches security audit events to <see cref="ITokenAuditSink"/> while shielding authentication flows from observer failures.
/// </summary>
internal static class ShieldedAuditDispatcher
{
   public static void Emit(ITokenAuditSink sink, in TokenAuditEvent auditEvent)
   {
      if (ReferenceEquals(sink, NullTokenAuditSink.Instance))
      {
         return;
      }

      try
      {
         sink.Record(in auditEvent);
      }
      catch
      {
         // ignored
      }
   }
}
