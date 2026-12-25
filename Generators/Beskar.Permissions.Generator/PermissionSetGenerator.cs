using Beskar.Permissions.Generator.Helpers.Diagnostics;
using Beskar.Permissions.Generator.Models;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Permissions.Generator;

/// <summary>
/// Incremental Roslyn source generator compiling <c>[PermissionSet]</c> enums onto <c>Beskar.Memory</c>
/// <c>Flags128</c>, <c>Flags256</c>, and 512-bit <c>PermissionMask512</c> bitmasks with zero-allocation checks,
/// roles, implications, and span scope parsers.
/// </summary>
[Generator(LanguageNames.CSharp)]
public sealed partial class PermissionSetGenerator : IIncrementalGenerator
{
   internal const string GeneratorName = "Beskar.Permissions.Generator";
   internal const string GeneratorVersion = "11.0.0";
   internal const string TransformStepName = "PermissionSetTransform";

   /// <inheritdoc />
   public void Initialize(IncrementalGeneratorInitializationContext context)
   {
      var permissionSets = context.SyntaxProvider
         .ForAttributeWithMetadataName(
            PermissionSetAttributeMetadataName,
            predicate: static (node, _) => node is EnumDeclarationSyntax,
            transform: static (ctx, ct) => Transform(ctx, ct))
         .WithTrackingName(TransformStepName);

      context.RegisterSourceOutput(permissionSets, static (spc, maybeSpec) => Render(spc, maybeSpec));
   }
}
