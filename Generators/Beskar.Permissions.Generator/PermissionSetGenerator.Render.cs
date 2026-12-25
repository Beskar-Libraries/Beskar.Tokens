using Beskar.Permissions.Generator.Helpers.Diagnostics;
using Beskar.Permissions.Generator.Models;
using Beskar.Permissions.Generator.Rendering;
using Microsoft.CodeAnalysis;

namespace Beskar.Permissions.Generator;

public sealed partial class PermissionSetGenerator
{
   private static void Render(SourceProductionContext context, MaybeSpec<PermissionSetSpec> maybeSpec)
   {
      context.DispatchDiagnostics(DiagnosticDescriptors, maybeSpec);

      if (!maybeSpec.HasValue)
      {
         return;
      }

      var spec = maybeSpec.Value;
      var renderer = new PermissionSetRenderer(context, in spec);
      renderer.Render(spec.HintFileName);
   }
}
