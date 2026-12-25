using Beskar.Permissions.Contracts.Models;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Audit.Sinks;

internal readonly record struct TokenAuditWorkItem(
   bool IsTokenEvent,
   TokenAuditEvent TokenEvent,
   PermissionAuditEvent PermissionEvent,
   TaskCompletionSource? FlushBarrier);
