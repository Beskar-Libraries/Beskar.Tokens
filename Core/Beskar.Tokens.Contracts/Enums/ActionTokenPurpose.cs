using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Cryptographically bound purpose for signed or encrypted one-time action tokens.
/// </summary>
[FastEnum]
public enum ActionTokenPurpose : byte
{
   /// <summary>Passwordless magic-link sign-in.</summary>
   MagicLinkLogin = 1,

   /// <summary>Email address ownership verification.</summary>
   EmailVerification = 2,

   /// <summary>Password reset confirmation.</summary>
   PasswordReset = 3,

   /// <summary>Multi-factor authentication challenge continuation.</summary>
   MfaChallenge = 4,

   /// <summary>Organization or workspace invitation acceptance.</summary>
   InviteAccept = 5,

   /// <summary>New device or session approval.</summary>
   DeviceApproval = 6,

   /// <summary>Sensitive-operation step-up verification.</summary>
   StepUpVerification = 7,

   /// <summary>API key creation or privilege escalation confirmation.</summary>
   ApiKeyConfirmation = 8,

   /// <summary>Email address change confirmation.</summary>
   EmailChange = 9,

   /// <summary>Caller-defined custom purpose paired with <c>CustomPurpose</c>.</summary>
   Custom = 255
}
