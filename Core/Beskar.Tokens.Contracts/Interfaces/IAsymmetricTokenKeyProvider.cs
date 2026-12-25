using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Contracts.Interfaces;

/// <summary>
/// Provides versioned asymmetric signing and verification keys (ECDSA, RSA, Ed25519, and FIPS 204 ML-DSA) without exposing private key material to callers.
/// </summary>
public interface IAsymmetricTokenKeyProvider
{
   /// <summary>Signs <paramref name="data"/> with the active (or explicitly requested) key compatible with <paramref name="algorithm"/>.</summary>
   public Result<string, TokenError> TrySignJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<byte> data,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null);

   /// <summary>Verifies a JWT signature against the specified key (or any active/non-revoked key compatible with <paramref name="algorithm"/> when <paramref name="keyId"/> is empty).</summary>
   public Result<string, TokenError> TryVerifyJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> data,
      ReadOnlySpan<byte> signature);

   /// <summary>Signs a PASETO v3.public payload using ECDSA P-384 and outputs the 96-byte IEEE P1363 signature and key ID.</summary>
   public Result<string, TokenError> TrySignPasetoV3Public(
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null);

   /// <summary>Verifies a PASETO v3.public signature using the specified key (or compatible P-384 keys when <paramref name="keyId"/> is empty).</summary>
   public Result<string, TokenError> TryVerifyPasetoV3Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      ReadOnlySpan<byte> signature);

   /// <summary>Signs a PASETO v4.public pre-authentication buffer using Ed25519 and outputs the 64-byte signature and key ID.</summary>
   public Result<string, TokenError> TrySignPasetoV4Public(
      ReadOnlySpan<byte> preAuthData,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null);

   /// <summary>Verifies a PASETO v4.public Ed25519 signature over <paramref name="preAuthData"/>.</summary>
   public Result<string, TokenError> TryVerifyPasetoV4Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> preAuthData,
      ReadOnlySpan<byte> signature);

   /// <summary>Returns all non-revoked public keys for JWKS distribution or external verification.</summary>
   public IReadOnlyList<AsymmetricPublicKeyInfo> GetPublicKeys();
}
