using System.Collections.Concurrent;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Tests.Fixtures;

public sealed class CapturingTokenAuditSink : ITokenAuditSink
{
   private readonly ConcurrentQueue<TokenAuditEvent> _events = new();

   public IReadOnlyList<TokenAuditEvent> Snapshot()
      => [.. _events];

   public void Record(in TokenAuditEvent auditEvent)
   {
      _events.Enqueue(auditEvent);
   }
}
