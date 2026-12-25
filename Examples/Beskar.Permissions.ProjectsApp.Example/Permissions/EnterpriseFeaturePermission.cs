using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Contracts.Enums;

namespace Beskar.Permissions.ProjectsApp.Example.Permissions;

/// <summary>
/// High-scale 512-bit permission catalog backed by a low/high <c>Flags256</c> pair (<c>PermissionMask512</c>)
/// demonstrating zero-allocation checks across bits 0..511.
/// </summary>
[PermissionSet(Width = PermissionMaskWidth.Auto)]
[PermissionRole("PlatformOperator", "catalog:core:read", "catalog:analytics:export", "catalog:governance:attest")]
public enum EnterpriseFeaturePermission : ushort
{
   /// <summary>Low-half core read permission (bit 0).</summary>
   [Permission("catalog:core:read", Category = "Core")]
   CoreRead = 0,

   /// <summary>Low-half boundary permission (bit 255).</summary>
   [Permission("catalog:analytics:export", Category = "Analytics", Implies = ["catalog:core:read"])]
   AnalyticsExport = 255,

   /// <summary>High-half start permission (bit 256).</summary>
   [Permission("catalog:ai:train", Category = "AI", Implies = ["catalog:analytics:export"])]
   AiTrain = 256,

   /// <summary>High-half maximum bit permission (bit 511).</summary>
   [Permission("catalog:governance:attest", Category = "Governance", Implies = ["catalog:ai:train"])]
   GovernanceAttest = 511
}
