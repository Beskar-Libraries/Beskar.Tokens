using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.Pipelines.Example;

/// <summary>
/// Permission catalog used by the <c>Beskar.Tokens.Pipelines</c> cluster example.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Bits128)]
[PermissionRole("Operator", "jobs:read", "jobs:dispatch", Description = "Pipeline job operator")]
[PermissionRole("ClusterRoot", "*", Description = "Full cluster root role")]
[PermissionRole("RestrictedAdmin", "*", Denies = ["cluster:shutdown"], Description = "Cluster admin with explicit shutdown deny")]
public enum PipelineDemoPermission
{
   /// <summary>Inspect queued pipeline jobs.</summary>
   [Permission("jobs:read", Category = "Jobs")]
   JobsRead = 0,

   /// <summary>Dispatch pipeline jobs (implies jobs:read).</summary>
   [Permission("jobs:dispatch", Category = "Jobs", Implies = ["jobs:read"])]
   JobsDispatch = 1,

   /// <summary>Gracefully shut down cluster nodes.</summary>
   [Permission("cluster:shutdown", Category = "Cluster")]
   ClusterShutdown = 64
}
