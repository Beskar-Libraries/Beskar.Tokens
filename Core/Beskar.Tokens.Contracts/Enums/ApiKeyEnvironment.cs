using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Deployment environment segment encoded into prefixed API keys (for example, <c>bsk_live_...</c>).
/// </summary>
[FastEnum]
public enum ApiKeyEnvironment : byte
{
   /// <summary>Production live environment (<c>live</c>).</summary>
   Live = 1,

   /// <summary>Automated or manual test environment (<c>test</c>).</summary>
   Test = 2,

   /// <summary>Customer sandbox environment (<c>sandbox</c>).</summary>
   Sandbox = 3,

   /// <summary>Local development environment (<c>dev</c>).</summary>
   Dev = 4,

   /// <summary>Pre-production staging environment (<c>staging</c>).</summary>
   Staging = 5,

   /// <summary>Custom caller-defined environment label.</summary>
   Custom = 6
}
