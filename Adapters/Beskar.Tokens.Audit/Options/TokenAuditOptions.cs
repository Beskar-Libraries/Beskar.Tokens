using Beskar.Audit.Contracts.Enums;
using Beskar.Permissions.Contracts.Models;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Audit.Options;

/// <summary>
/// Configuration controlling how <c>Beskar.Tokens</c> and <c>Beskar.Permissions</c> security events are recorded into <c>Beskar.Audit</c>.
/// </summary>
public sealed class TokenAuditOptions
{
   /// <summary>Gets or sets the audit category name (defaults to <c>"security.auth"</c>).</summary>
   public string Category { get; init; } = "security.auth";

   /// <summary>Gets or sets the default audit scope type (defaults to <c>"tenant"</c>).</summary>
   public string ScopeType { get; init; } = "tenant";

   /// <summary>Gets or sets the fallback scope identifier when an event has no tenant (defaults to <c>"global"</c>).</summary>
   public string DefaultScopeId { get; init; } = "global";

   /// <summary>Gets or sets the fallback actor identifier when an event has no subject (defaults to <c>"anonymous"</c>).</summary>
   public string DefaultActorId { get; init; } = "anonymous";

   /// <summary>Gets or sets whether routine successful token validations are audited (defaults to <see langword="false"/> to keep volume lean).</summary>
   public bool AuditSuccessfulValidations { get; init; }

   /// <summary>Gets or sets whether successful permission evaluations are audited (defaults to <see langword="false"/>).</summary>
   public bool AuditAllowedPermissions { get; init; }

   /// <summary>Gets or sets the maximum number of queued events per priority lane (defaults to 4,096).</summary>
   public int MaxQueuedEvents { get; init; } = 4096;

   /// <summary>Gets or sets the maximum graceful drain duration before canceling in-flight audit writes during disposal (defaults to 5 seconds).</summary>
   public TimeSpan ShutdownDrainTimeout { get; init; } = TimeSpan.FromSeconds(5);

   /// <summary>Gets or sets the severity applied to routine authentication events.</summary>
   public AuditSeverity RoutineSeverity { get; init; } = AuditSeverity.Info;

   /// <summary>Gets or sets the severity applied to key/token lifecycle mutations (creation, rotation, enrollment).</summary>
   public AuditSeverity MutationSeverity { get; init; } = AuditSeverity.Notice;

   /// <summary>Gets or sets the severity applied to revocations, lockouts, and permission denials.</summary>
   public AuditSeverity SecuritySeverity { get; init; } = AuditSeverity.Warning;

   /// <summary>Gets or sets an optional shielded callback invoked if writing to <c>IAuditRecorder</c> throws.</summary>
   public Action<Exception>? OnRecorderException { get; init; }

   /// <summary>Gets or sets an optional shielded callback invoked when a token event is dropped due to queue saturation.</summary>
   public Action<TokenAuditEvent>? OnTokenEventDropped { get; init; }

   /// <summary>Gets or sets an optional shielded callback invoked when a permission audit event is dropped due to queue saturation.</summary>
   public Action<PermissionAuditEvent>? OnPermissionEventDropped { get; init; }
}
