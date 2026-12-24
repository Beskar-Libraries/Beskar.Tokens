using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Describes the outcome of verifying a plaintext password against an encoded PHC hash.
/// </summary>
[FastEnum]
public enum PasswordVerificationStatus : byte
{
   /// <summary>Password verification failed or the stored hash was malformed or rejected by policy.</summary>
   Failed = 0,

   /// <summary>Password verified cleanly and the stored hash satisfies all active policy parameters.</summary>
   Success = 1,

   /// <summary>Password verified cleanly, but the stored hash should be rehashed with active parameters or pepper.</summary>
   SuccessRehashNeeded = 2
}
