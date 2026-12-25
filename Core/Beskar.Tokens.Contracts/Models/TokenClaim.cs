using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Reflection-free custom claim entry carried in JWT and PASETO payloads.
/// </summary>
/// <param name="Name">Claim key name.</param>
/// <param name="Value">Invariant string representation of the claim value.</param>
/// <param name="Kind">JSON value kind preserved during serialization.</param>
public readonly record struct TokenClaim(
   string Name,
   string Value,
   TokenClaimValueKind Kind = TokenClaimValueKind.String);
