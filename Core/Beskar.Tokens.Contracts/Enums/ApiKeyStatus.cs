using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Lifecycle status of a persisted API key record.
/// </summary>
[FastEnum]
public enum ApiKeyStatus : byte
{
   /// <summary>Key is active and accepted for authentication.</summary>
   Active = 1,

   /// <summary>Key is inside a bounded rotation grace overlap window prior to automatic expiration.</summary>
   Rotating = 2,

   /// <summary>Key has been explicitly revoked and must be rejected.</summary>
   Revoked = 3,

   /// <summary>Key has passed its expiration timestamp.</summary>
   Expired = 4
}
