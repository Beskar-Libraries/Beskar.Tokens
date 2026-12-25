using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions.Contracts.Models;

/// <summary>
/// Captures the structured outcome of a bitmask permission evaluation including diagnostic bitmasks for missing,
/// explicitly denied, and scope-attenuated permissions.
/// </summary>
/// <typeparam name="TMask">The compiled permission mask type.</typeparam>
public readonly record struct PermissionEvaluationResult<TMask>(
   bool IsAllowed,
   PermissionDenyReason DenyReason,
   TMask EffectiveMask,
   TMask MissingMask,
   TMask DeniedByExplicitDenyMask,
   TMask AttenuatedByScopeMask,
   DateTimeOffset EvaluatedAtUtc)
   where TMask : struct, IPermissionMask<TMask>;
