using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Categorizes cryptographic, structural, lifecycle, and policy failures across all <c>Beskar.Tokens</c> primitives.
/// </summary>
[FastEnum]
public enum TokenErrorCode : byte
{
   /// <summary>No error occurred.</summary>
   None = 0,

   /// <summary>Token format, delimiters, or encoding is malformed.</summary>
   MalformedToken = 1,

   /// <summary>Algorithm is unsupported, forbidden (such as <c>alg: none</c>), or not in the configured allow-list.</summary>
   UnsupportedAlgorithm = 2,

   /// <summary>Token protocol version or purpose is unsupported or disallowed.</summary>
   UnsupportedVersion = 3,

   /// <summary>Cryptographic signature, MAC, or AEAD authentication tag verification failed.</summary>
   InvalidSignature = 4,

   /// <summary>Token header is malformed, contains duplicate keys, or declares unsupported critical extensions.</summary>
   InvalidHeader = 5,

   /// <summary>Token payload is malformed, contains duplicate keys, or fails schema validation.</summary>
   InvalidPayload = 6,

   /// <summary>Token footer is malformed, oversized, or fails validation.</summary>
   InvalidFooter = 7,

   /// <summary>Token or credential has expired.</summary>
   Expired = 8,

   /// <summary>Token is not yet valid according to its <c>nbf</c> claim.</summary>
   NotYetValid = 9,

   /// <summary>Token <c>iat</c> timestamp is outside the acceptable range.</summary>
   InvalidIssuedAt = 10,

   /// <summary>Token issuer (<c>iss</c>) does not match the expected issuer.</summary>
   IssuerMismatch = 11,

   /// <summary>Token audience (<c>aud</c>) does not contain an expected audience.</summary>
   AudienceMismatch = 12,

   /// <summary>Token subject (<c>sub</c>) does not match the expected subject.</summary>
   SubjectMismatch = 13,

   /// <summary>Credential does not hold all required scopes.</summary>
   ScopeInsufficient = 14,

   /// <summary>Token or API key has been revoked.</summary>
   Revoked = 15,

   /// <summary>Referenced signing or encryption key could not be found.</summary>
   KeyNotFound = 16,

   /// <summary>Referenced signing or encryption key has been revoked.</summary>
   KeyRevoked = 17,

   /// <summary>Referenced signing or encryption key has expired.</summary>
   KeyExpired = 18,

   /// <summary>Referenced key is bound to an incompatible cryptographic purpose or algorithm.</summary>
   KeyPurposeMismatch = 19,

   /// <summary>Single-use token or recovery code has already been consumed.</summary>
   AlreadyConsumed = 20,

   /// <summary>Action token purpose does not match the expected purpose.</summary>
   PurposeMismatch = 21,

   /// <summary>Action token target or binding context does not match the caller.</summary>
   BindingMismatch = 22,

   /// <summary>Caller IP address or origin is not permitted for this API key.</summary>
   OriginNotAllowed = 23,

   /// <summary>Account or MFA subject is temporarily locked out due to repeated failures.</summary>
   LockedOut = 24,

   /// <summary>Provided TOTP, HOTP, or recovery code is invalid.</summary>
   InvalidCode = 25,

   /// <summary>Replay of an already-used TOTP time step or older step was detected.</summary>
   ReplayDetected = 26,

   /// <summary>API key prefix or environment does not match the configured policy.</summary>
   PrefixMismatch = 27,

   /// <summary>API key CRC-32 checksum verification failed locally.</summary>
   ChecksumMismatch = 28,

   /// <summary>Encoded token, header, payload, or footer exceeds maximum permitted byte size.</summary>
   PayloadTooLarge = 29,

   /// <summary>Invalid argument or configuration value was provided.</summary>
   InvalidArgument = 30,

   /// <summary>Key provider or service has been disposed.</summary>
   Disposed = 31,

   /// <summary>Underlying storage capacity or durability error prevented completing the operation safely.</summary>
   StorageError = 32
}
