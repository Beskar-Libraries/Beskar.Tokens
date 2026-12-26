using System.Collections.Immutable;
using System.Reflection;
using Beskar.Memory.Flags;
using Beskar.Permissions.Contracts.Attributes;
using Beskar.Permissions.Generator;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Permissions.Generator.Tests;

internal static class GeneratorTestHarness
{
   private static readonly List<MetadataReference> CachedReferences = CollectMetadataReferences();

   public static CSharpCompilation CreateCompilation(
      string[] sources,
      NullableContextOptions nullableOptions = NullableContextOptions.Enable)
   {
      var parseOptions = CSharpParseOptions.Default.WithLanguageVersion(LanguageVersion.Preview);
      var trees = new SyntaxTree[sources.Length];

      for (var i = 0; i < sources.Length; i++)
      {
         trees[i] = CSharpSyntaxTree.ParseText(sources[i], parseOptions, path: $"Source{i}.cs");
      }

      var options = new CSharpCompilationOptions(
         OutputKind.DynamicallyLinkedLibrary,
         nullableContextOptions: nullableOptions);

      return CSharpCompilation.Create(
         assemblyName: "PermissionsGeneratorTestAssembly",
         syntaxTrees: trees,
         references: CachedReferences,
         options: options);
   }

   public static GeneratorDriver CreateDriver()
   {
      var generator = new PermissionSetGenerator();
      var driverOptions = new GeneratorDriverOptions(
         IncrementalGeneratorOutputKind.None,
         trackIncrementalGeneratorSteps: true);

      return CSharpGeneratorDriver.Create(
         generators: [generator.AsSourceGenerator()],
         parseOptions: CSharpParseOptions.Default.WithLanguageVersion(LanguageVersion.Preview),
         driverOptions: driverOptions);
   }

   public static (GeneratorDriverRunResult RunResult, Compilation OutputCompilation, ImmutableArray<Diagnostic> Diagnostics) Run(
      string source,
      NullableContextOptions nullableOptions = NullableContextOptions.Enable)
   {
      var compilation = CreateCompilation([source], nullableOptions);
      var driver = CreateDriver();
      driver = driver.RunGeneratorsAndUpdateCompilation(compilation, out var outputCompilation, out var genDiagnostics);
      var allDiagnostics = genDiagnostics.AddRange(outputCompilation.GetDiagnostics());
      return (driver.GetRunResult(), outputCompilation, allDiagnostics);
   }

   private static List<MetadataReference> CollectMetadataReferences()
   {
      var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      var trusted = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;

      if (!string.IsNullOrEmpty(trusted))
      {
         foreach (var path in trusted.Split(Path.PathSeparator))
         {
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
               paths.Add(path);
            }
         }
      }

      AddAssemblyLocation(paths, typeof(Flags128).Assembly);
      AddAssemblyLocation(paths, typeof(PermissionSetAttribute).Assembly);
      AddAssemblyLocation(paths, typeof(PermissionPolicyEngine<>).Assembly);

      var refs = new List<MetadataReference>(paths.Count);

      foreach (var path in paths)
      {
         refs.Add(MetadataReference.CreateFromFile(path));
      }

      return refs;
   }

   private static void AddAssemblyLocation(HashSet<string> paths, Assembly assembly)
   {
      if (!string.IsNullOrEmpty(assembly.Location) && File.Exists(assembly.Location))
      {
         paths.Add(assembly.Location);
      }
   }
}
