using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.Contracts.Models;

/// <summary>
/// Structured, allocation-friendly error returned by <c>Beskar.Tokens</c> operations.
/// </summary>
/// <param name="Code">Machine-readable failure classification.</param>
/// <param name="Message">Concise human-readable error message without secret material.</param>
public readonly record struct TokenError(TokenErrorCode Code, string Message)
{
   /// <summary>Creates a <see cref="TokenError"/> with the specified code and message.</summary>
   public static TokenError Create(TokenErrorCode code, string message)
      => new(code, message);

   /// <summary>Creates a malformed-token error.</summary>
   public static TokenError Malformed(string message)
      => new(TokenErrorCode.MalformedToken, message);

   /// <summary>Creates an invalid-signature error.</summary>
   public static TokenError InvalidSignature(string message = "Cryptographic signature or MAC verification failed.")
      => new(TokenErrorCode.InvalidSignature, message);

   /// <summary>Creates an expired-token error.</summary>
   public static TokenError Expired(string message = "Token has expired.")
      => new(TokenErrorCode.Expired, message);

   /// <summary>Creates a revoked-token error.</summary>
   public static TokenError Revoked(string message = "Token or credential has been revoked.")
      => new(TokenErrorCode.Revoked, message);

   /// <summary>Creates a key-not-found error.</summary>
   public static TokenError KeyNotFound(string keyId)
      => new(TokenErrorCode.KeyNotFound, $"Key '{keyId}' was not found.");

   /// <summary>Creates a key-revoked error.</summary>
   public static TokenError KeyRevoked(string keyId)
      => new(TokenErrorCode.KeyRevoked, $"Key '{keyId}' has been revoked.");

   /// <summary>Creates a payload-too-large error.</summary>
   public static TokenError PayloadTooLarge(string message)
      => new(TokenErrorCode.PayloadTooLarge, message);

   /// <summary>Creates an invalid-argument error.</summary>
   public static TokenError InvalidArgument(string message)
      => new(TokenErrorCode.InvalidArgument, message);
}
