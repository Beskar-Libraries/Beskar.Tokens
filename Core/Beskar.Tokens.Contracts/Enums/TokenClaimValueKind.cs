using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Tokens.Contracts.Enums;

/// <summary>
/// Scalar JSON value kind preserved for custom JWT and PASETO claims without reflection.
/// </summary>
[FastEnum]
public enum TokenClaimValueKind : byte
{
   /// <summary>JSON string value.</summary>
   String = 0,

   /// <summary>JSON numeric value formatted invariantly.</summary>
   Number = 1,

   /// <summary>JSON boolean value (<c>true</c> or <c>false</c>).</summary>
   Boolean = 2
}
