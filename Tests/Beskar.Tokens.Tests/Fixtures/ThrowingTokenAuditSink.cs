using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class ThrowingTokenAuditSink : ITokenAuditSink
{
   public int Count { get; private set; }

   public void Record(in TokenAuditEvent auditEvent)
   {
      Count++;
      throw new InvalidOperationException("Audit sink failed");
   }
}
