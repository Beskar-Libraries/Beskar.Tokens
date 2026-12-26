using Beskar.Memory.Results;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class RotatingAsymmetricKeyProvider(IAsymmetricTokenKeyProvider inner) : IAsymmetricTokenKeyProvider
{
   public Action<string?>? OnBeforeSign { get; set; }

   public IReadOnlyList<AsymmetricPublicKeyInfo> GetPublicKeys()
      => inner.GetPublicKeys();

   public Result<string, TokenError> TrySignJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<byte> data,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      OnBeforeSign?.Invoke(requestedKeyId);
      return inner.TrySignJwt(algorithm, data, signatureDestination, out signatureLength, requestedKeyId);
   }

   public Result<string, TokenError> TryVerifyJwt(
      JwtAlgorithm algorithm,
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> data,
      ReadOnlySpan<byte> signature)
      => inner.TryVerifyJwt(algorithm, keyId, data, signature);

   public Result<string, TokenError> TrySignPasetoV3Public(
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      OnBeforeSign?.Invoke(requestedKeyId);
      return inner.TrySignPasetoV3Public(message, footer, implicitAssertion, signatureDestination, out signatureLength, requestedKeyId);
   }

   public Result<string, TokenError> TryVerifyPasetoV3Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> message,
      ReadOnlySpan<byte> footer,
      ReadOnlySpan<byte> implicitAssertion,
      ReadOnlySpan<byte> signature)
      => inner.TryVerifyPasetoV3Public(keyId, message, footer, implicitAssertion, signature);

   public Result<string, TokenError> TrySignPasetoV4Public(
      ReadOnlySpan<byte> preAuthData,
      Span<byte> signatureDestination,
      out int signatureLength,
      string? requestedKeyId = null)
   {
      OnBeforeSign?.Invoke(requestedKeyId);
      return inner.TrySignPasetoV4Public(preAuthData, signatureDestination, out signatureLength, requestedKeyId);
   }

   public Result<string, TokenError> TryVerifyPasetoV4Public(
      ReadOnlySpan<char> keyId,
      ReadOnlySpan<byte> preAuthData,
      ReadOnlySpan<byte> signature)
      => inner.TryVerifyPasetoV4Public(keyId, preAuthData, signature);
}
