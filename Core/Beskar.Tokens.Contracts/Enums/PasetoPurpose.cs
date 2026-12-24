using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Supported PASETO token purposes.
/// </summary>
[FastEnum]
public enum PasetoPurpose : byte
{
   /// <summary>Symmetric authenticated encryption (<c>local</c>).</summary>
   Local = 1,

   /// <summary>Asymmetric digital signature (<c>public</c>).</summary>
   Public = 2
}
