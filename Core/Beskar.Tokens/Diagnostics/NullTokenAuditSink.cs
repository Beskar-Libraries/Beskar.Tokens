using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Diagnostics;

/// <summary>
/// Zero-overhead no-op <see cref="ITokenAuditSink"/> used when no audit sink is registered.
/// </summary>
public sealed class NullTokenAuditSink : ITokenAuditSink
{
   /// <summary>Gets the shared singleton instance.</summary>
   public static NullTokenAuditSink Instance { get; } = new();

   private NullTokenAuditSink()
   {
   }

   /// <inheritdoc />
   public void Record(in TokenAuditEvent auditEvent)
   {
   }
}
