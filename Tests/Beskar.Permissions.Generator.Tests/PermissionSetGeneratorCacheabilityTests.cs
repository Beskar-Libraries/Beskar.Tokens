using System.Collections;
using System.Reflection;
using Beskar.Permissions.Generator;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Generator.Tests;

public sealed class PermissionSetGeneratorCacheabilityTests
{
   [Test]
   public async Task UnrelatedFileEditAndUnrelatedEnumEditHitCachedOrUnchanged()
   {
      const string permSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Editor", "orders:write")]
         public enum AppPerm
         {
            [Permission("orders:read")]
            OrdersRead = 0,
            [Permission("orders:write", Implies = ["orders:read"])]
            OrdersWrite = 1
         }
         """;

      const string unrelatedV1 = """
         namespace SampleApp;

         public enum PlainEnum
         {
            One = 1
         }

         public sealed class Helper
         {
            public int Value => 1;
         }
         """;

      const string unrelatedV2 = """
         namespace SampleApp;

         public enum PlainEnum
         {
            One = 1,
            Two = 2
         }

         public sealed class Helper
         {
            public int Value => 42;
            public string Name => "updated";
         }
         """;

      var compilation1 = GeneratorTestHarness.CreateCompilation([permSource, unrelatedV1]);
      var driver = GeneratorTestHarness.CreateDriver();

      driver = driver.RunGenerators(compilation1);
      var run1 = driver.GetRunResult();
      await Assert.That(run1.GeneratedTrees.Length).IsEqualTo(1);

      var parseOptions = CSharpParseOptions.Default.WithLanguageVersion(LanguageVersion.Preview);
      var newTree = CSharpSyntaxTree.ParseText(unrelatedV2, parseOptions, path: "Source1.cs");
      var compilation2 = compilation1.ReplaceSyntaxTree(compilation1.SyntaxTrees[1], newTree);

      driver = driver.RunGenerators(compilation2);
      var run2 = driver.GetRunResult();
      var genResult2 = run2.Results[0];

      var transformSteps = genResult2.TrackedSteps[PermissionSetGenerator.TransformStepName];
      await Assert.That(transformSteps.Length).IsEqualTo(1);

      foreach (var output in transformSteps[0].Outputs)
      {
         await Assert.That(output.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged).IsTrue();
      }

      var sourceOutputSteps = genResult2.TrackedOutputSteps["SourceOutput"];

      foreach (var step in sourceOutputSteps)
      {
         foreach (var output in step.Outputs)
         {
            await Assert.That(output.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged).IsTrue();
         }
      }
   }

   [Test]
   public async Task PipelineOutputsContainNoForbiddenRoslynTypesOrReferenceComparedCollections()
   {
      const string permSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Admin", "*")]
         public enum AuditedPerm
         {
            [Permission("items:read")]
            ItemsRead = 0,
            [Permission("items:write", Implies = ["items:read"])]
            ItemsWrite = 1
         }
         """;

      var compilation = GeneratorTestHarness.CreateCompilation([permSource]);
      var driver = GeneratorTestHarness.CreateDriver();
      driver = driver.RunGenerators(compilation);
      var genResult = driver.GetRunResult().Results[0];

      var transformSteps = genResult.TrackedSteps[PermissionSetGenerator.TransformStepName];
      await Assert.That(transformSteps.Length).IsEqualTo(1);

      var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
      var violations = new List<string>();

      foreach (var output in transformSteps[0].Outputs)
      {
         InspectObjectGraph(output.Value, "root", visited, violations);
      }

      await Assert.That(violations.Count).IsEqualTo(0);
   }

   [Test]
   public async Task Flags512PipelineHitsCachedOnUnrelatedEditAndHasNoForbiddenTypes()
   {
      const string perm512Source = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Bits512)]
         [PermissionRole("Super", "alpha:low", "omega:high")]
         public enum WidePerm : ushort
         {
            [Permission("alpha:low")]
            Low = 0,
            [Permission("omega:high", Implies = ["alpha:low"])]
            High = 511
         }
         """;

      const string helperV1 = "namespace SampleApp; public sealed class Extra { public int A => 1; }";
      const string helperV2 = "namespace SampleApp; public sealed class Extra { public int A => 2; public int B => 3; }";

      var compilation1 = GeneratorTestHarness.CreateCompilation([perm512Source, helperV1]);
      var driver = GeneratorTestHarness.CreateDriver();
      driver = driver.RunGenerators(compilation1);

      var genResult1 = driver.GetRunResult().Results[0];
      var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
      var violations = new List<string>();

      foreach (var output in genResult1.TrackedSteps[PermissionSetGenerator.TransformStepName][0].Outputs)
      {
         InspectObjectGraph(output.Value, "root512", visited, violations);
      }

      await Assert.That(violations.Count).IsEqualTo(0);

      var parseOptions = CSharpParseOptions.Default.WithLanguageVersion(LanguageVersion.Preview);
      var compilation2 = compilation1.ReplaceSyntaxTree(
         compilation1.SyntaxTrees[1],
         CSharpSyntaxTree.ParseText(helperV2, parseOptions, path: "Source1.cs"));

      driver = driver.RunGenerators(compilation2);
      var genResult2 = driver.GetRunResult().Results[0];

      foreach (var output in genResult2.TrackedSteps[PermissionSetGenerator.TransformStepName][0].Outputs)
      {
         await Assert.That(output.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged).IsTrue();
      }

      foreach (var step in genResult2.TrackedOutputSteps["SourceOutput"])
      {
         foreach (var output in step.Outputs)
         {
            await Assert.That(output.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged).IsTrue();
         }
      }
   }

   private static void InspectObjectGraph(object? value, string path, HashSet<object> visited, List<string> violations)
   {
      if (value is null)
      {
         return;
      }

      var type = value.GetType();

      if (type.IsPrimitive || type == typeof(string) || type == typeof(decimal) || type.IsEnum)
      {
         return;
      }

      if (!type.IsValueType && !visited.Add(value))
      {
         return;
      }

      if (typeof(ISymbol).IsAssignableFrom(type)
         || typeof(SyntaxNode).IsAssignableFrom(type)
         || typeof(SemanticModel).IsAssignableFrom(type)
         || typeof(Location).IsAssignableFrom(type)
         || typeof(Compilation).IsAssignableFrom(type))
      {
         violations.Add($"Forbidden Roslyn type {type.FullName} at {path}");
         return;
      }

      if (type.IsArray && !path.EndsWith(".Array", StringComparison.Ordinal))
      {
         violations.Add($"Raw reference-compared array {type.FullName} at {path}");
      }

      if (type.IsGenericType)
      {
         var genericDef = type.GetGenericTypeDefinition();

         if (genericDef == typeof(List<>) || genericDef == typeof(Dictionary<,>) || genericDef == typeof(HashSet<>))
         {
            violations.Add($"Mutable reference-compared collection {type.FullName} at {path}");
         }
      }

      if (value is IEnumerable enumerable)
      {
         var idx = 0;

         foreach (var item in enumerable)
         {
            InspectObjectGraph(item, $"{path}[{idx}]", visited, violations);
            idx++;
         }

         return;
      }

      foreach (var field in type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
      {
         if (field.Name.Contains("k__BackingField", StringComparison.Ordinal))
         {
            var clean = field.Name;
            InspectObjectGraph(field.GetValue(value), $"{path}.{clean}", visited, violations);
         }
         else
         {
            InspectObjectGraph(field.GetValue(value), $"{path}.{field.Name}", visited, violations);
         }
      }
   }
}
