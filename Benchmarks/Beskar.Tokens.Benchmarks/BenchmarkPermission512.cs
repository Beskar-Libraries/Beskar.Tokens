using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Tokens.Benchmarks;

/// <summary>
/// 512-bit permission set backed by a low/high <c>Flags256</c> pair used for large-catalog authorization benchmarks.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Auto)]
[PermissionRole("PlatformOperator", "catalog:core:read", "catalog:analytics:export", "catalog:governance:attest")]
public enum BenchmarkPermission512 : ushort
{
   /// <summary>Core read permission (bit 0).</summary>
   [Permission("catalog:core:read")]
   CoreRead = 0,

   /// <summary>Analytics export permission (bit 255, implies catalog:core:read).</summary>
   [Permission("catalog:analytics:export", Implies = ["catalog:core:read"])]
   AnalyticsExport = 255,

   /// <summary>AI training permission (bit 256, implies catalog:analytics:export).</summary>
   [Permission("catalog:ai:train", Implies = ["catalog:analytics:export"])]
   AiTrain = 256,

   /// <summary>Governance attestation permission (bit 511, implies catalog:ai:train).</summary>
   [Permission("catalog:governance:attest", Implies = ["catalog:ai:train"])]
   GovernanceAttest = 511
}
