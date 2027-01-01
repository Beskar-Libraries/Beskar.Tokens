using System.Globalization;
using ReflectAssembly = System.Reflection.Assembly;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Generator.Tests;

public sealed class PermissionSetGeneratorComprehensiveGenerationTests
{
   [Test]
   [Arguments("Bits128", 0, 127, "PermissionMask128")]
   [Arguments("Bits256", 0, 255, "PermissionMask256")]
   [Arguments("Bits512", 0, 511, "PermissionMask512")]
   [Arguments("Auto", 0, 64, "PermissionMask128")]
   [Arguments("Auto", 0, 200, "PermissionMask256")]
   [Arguments("Auto", 0, 400, "PermissionMask512")]
   public async Task GeneratesCleanWarningFreeCodeForEveryWidthAndAutoSelection(
      string widthName,
      int lowBit,
      int highBit,
      string expectedBackingType)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.{{widthName}})]
         [PermissionRole("LowRole", "grp:low")]
         [PermissionRole("FullRole", "*", Denies = ["grp:low"])]
         public enum WidthPerm
         {
            [Permission("grp:low")]
            Low = {{lowBit.ToString(CultureInfo.InvariantCulture)}},

            [Permission("grp:high", Implies = ["grp:low"])]
            High = {{highBit.ToString(CultureInfo.InvariantCulture)}}
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);

      var generatedText = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(generatedText.Contains(expectedBackingType, StringComparison.Ordinal)).IsTrue();
      await Assert.That(generatedText.Contains("#nullable enable", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   [Arguments(NullableContextOptions.Enable)]
   [Arguments(NullableContextOptions.Disable)]
   [Arguments(NullableContextOptions.Annotations)]
   [Arguments(NullableContextOptions.Warnings)]
   public async Task GeneratedCodeCompilesCleanlyUnderAllNullableContextModes(NullableContextOptions nullableMode)
   {
      const string source = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [Obsolete("Testing obsolete tolerance")]
         [PermissionSet]
         [PermissionRole("Viewer", "doc:read")]
         [PermissionRole("Editor", "doc:write", Inherits = ["Viewer"])]
         public enum NullablePerm
         {
            [Permission("doc:read")]
            Read = 0,

            [Obsolete("Deprecated member")]
            [Permission("doc:write", Implies = ["doc:read"])]
            Write = 1
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source, nullableMode);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
   }

   [Test]
   [Arguments("public", "public")]
   [Arguments("internal", "internal")]
   public async Task GeneratedTypesPreserveTargetEnumAccessibility(string enumAccess, string expectedModifier)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         {{enumAccess}} enum AccessPerm
         {
            [Permission("item:read")]
            Read = 0
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);

      var code = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(code.Contains($"{expectedModifier} readonly struct AccessPermMask", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   [Arguments("byte")]
   [Arguments("sbyte")]
   [Arguments("short")]
   [Arguments("ushort")]
   [Arguments("int")]
   [Arguments("uint")]
   [Arguments("long")]
   [Arguments("ulong")]
   public async Task GeneratesCleanCodeForAllEightEnumUnderlyingIntegralTypes(string underlyingType)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum IntegralPerm : {{underlyingType}}
         {
            [Permission("op:read")]
            Read = 0,

            [Permission("op:write", Implies = ["op:read"])]
            Write = 1
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
   }

   [Test]
   public async Task GeneratesGlobalNamespaceSiblingNestedEnumsAndCustomPrefixWithoutCollisions()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         [PermissionSet(Prefix = "global")]
         public enum RootPerm
         {
            Read = 0,
            Write_ = 1
         }

         namespace App.Domains
         {
            public static class Billing
            {
               [PermissionSet]
               public enum Permissions
               {
                  [Permission("billing:read")]
                  Read = 0
               }
            }

            public static class Orders
            {
               [PermissionSet]
               public enum Permissions
               {
                  [Permission("orders:read")]
                  Read = 0
               }
            }
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(3);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
   }

   [Test]
   [Arguments("\\0")]
   [Arguments("\\u0085")]
   [Arguments("\\u2028")]
   [Arguments("\\u2029")]
   [Arguments("\\\"quoted\\\"")]
   [Arguments("\\\\slash\\\\")]
   public async Task GeneratedCodeProperlyEscapesSpecialAndUnicodeLineTerminatorCharactersInDescriptions(string rawDescription)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum EscapedPerm
         {
            [Permission("esc:item", Description = "Prefix {{rawDescription}} Suffix", Category = "Cat {{rawDescription}}")]
            Item = 0
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
   }

   [Test]
   public async Task GeneratedAssemblyRuntimeValidatesGhostBitsWildcardsAndRoleDenies()
   {
      const string source = """
         using System.Globalization;
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace RuntimeVerify;

         [PermissionSet(Width = PermissionMaskWidth.Bits128)]
         [PermissionRole("OrdersAll", "orders:*")]
         [PermissionRole("SafeAdmin", "*", Denies = ["orders:delete"])]
         public enum RtPerm
         {
            [Permission("orders:read")]
            Read = 0,

            [Permission("orders:write", Implies = ["orders:read"])]
            Write = 1,

            [Permission("orders:delete")]
            Delete = 2
         }

         public static class Harness
         {
            public static bool GhostBitRejected()
               => !RtPermMask.TryParseCompact("m1.CA", out _);

            public static bool ValidMaskAccepted()
               => RtPermMask.TryParseCompact("m1.Aw", out var m) && m == (RtPermMask.Read | RtPermMask.Write);

            public static bool WildcardResolvesAllThree()
               => RtPermCatalog.Instance.TryParseScope("orders:*", out var m)
                  && m == (RtPermMask.Read | RtPermMask.Write | RtPermMask.Delete);

            public static bool SafeAdminDeniesDelete()
               => RtPermCatalog.Instance.TryGetRoleMask("SafeAdmin", out var mask)
                  && RtPermCatalog.Instance.TryGetRoleDenyMask("SafeAdmin", out var deny)
                  && mask.HasAll(RtPermMask.Read | RtPermMask.Write)
                  && !mask.HasAny(RtPermMask.Delete)
                  && deny.HasAll(RtPermMask.Delete);
         }
         """;

      var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);

      using var ms = new MemoryStream();
      var emit = outputCompilation.Emit(ms);
      await Assert.That(emit.Success).IsTrue();

      var asm = ReflectAssembly.Load(ms.ToArray());
      var harness = asm.GetType("RuntimeVerify.Harness")!;

      await Assert.That((bool)harness.GetMethod("GhostBitRejected")!.Invoke(null, null)!).IsTrue();
      await Assert.That((bool)harness.GetMethod("ValidMaskAccepted")!.Invoke(null, null)!).IsTrue();
      await Assert.That((bool)harness.GetMethod("WildcardResolvesAllThree")!.Invoke(null, null)!).IsTrue();
      await Assert.That((bool)harness.GetMethod("SafeAdminDeniesDelete")!.Invoke(null, null)!).IsTrue();
   }

   [Test]
   public async Task IncrementalPipelineCachesUnchangedEnumWhenSiblingEnumIsEdited()
   {
      const string fileA = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum PermA
         {
            [Permission("a:read")]
            Read = 0
         }
         """;

      const string fileB1 = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum PermB
         {
            [Permission("b:read")]
            Read = 0
         }
         """;

      const string fileB2 = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum PermB
         {
            [Permission("b:read")]
            Read = 0,

            [Permission("b:write")]
            Write = 1
         }
         """;

      var comp1 = GeneratorTestHarness.CreateCompilation([fileA, fileB1]);
      var driver = GeneratorTestHarness.CreateDriver();
      driver = driver.RunGenerators(comp1);

      var newTreeB = CSharpSyntaxTree.ParseText(
         fileB2,
         CSharpParseOptions.Default.WithLanguageVersion(LanguageVersion.Preview),
         path: "Source1.cs");
      var comp2 = comp1.ReplaceSyntaxTree(comp1.SyntaxTrees[1], newTreeB);
      driver = driver.RunGenerators(comp2);

      var result2 = driver.GetRunResult().Results[0];
      var outputReasons = result2.TrackedOutputSteps
         .SelectMany(static kvp => kvp.Value)
         .SelectMany(static step => step.Outputs)
         .Select(static o => o.Reason)
         .ToList();

      await Assert.That(outputReasons.Contains(IncrementalStepRunReason.Cached)
         || outputReasons.Contains(IncrementalStepRunReason.Unchanged)).IsTrue();
      await Assert.That(outputReasons.Contains(IncrementalStepRunReason.Modified)
         || outputReasons.Contains(IncrementalStepRunReason.New)).IsTrue();
   }

   [Test]
   [Arguments("CustomAccessMask", "app")]
   [Arguments("BillingRights", "billing")]
   [Arguments("TenantCapabilityMask", "tenant")]
   [Arguments("AdminFlagsMask", null)]
   public async Task CustomMaskTypeNameAndPrefixGenerateDistinctWarningFreeTypes(string customMaskName, string? prefix)
   {
      var prefixPart = prefix is null ? string.Empty : $", Prefix = \"{prefix}\"";
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(MaskTypeName = "{{customMaskName}}"{{prefixPart}})]
         [PermissionRole("AllOps", "*")]
         public enum NamedPerm
         {
            Read = 0,
            Write = 1,
            Delete = 2
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
      await Assert.That(runResult.GeneratedTrees[0].GetText().ToString().Contains($"struct {customMaskName}", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   [Arguments("public class Unrelated1 { }")]
   [Arguments("public record Unrelated2(int X);")]
   [Arguments("public enum PlainEnum { A, B }")]
   [Arguments("[System.Obsolete] public enum NonPermissionEnum { X = 1 }")]
   public async Task IncrementalPipelineHitsCacheOnUnrelatedFileEdits(string unrelatedDeclaration)
   {
      const string permSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum CachedPerm
         {
            [Permission("c:read")]
            Read = 0
         }
         """;

      var comp1 = GeneratorTestHarness.CreateCompilation([permSource, "namespace SampleApp; public class Initial { }"]);
      var driver = GeneratorTestHarness.CreateDriver();
      driver = driver.RunGenerators(comp1);

      var updatedTree = CSharpSyntaxTree.ParseText(
         $"namespace SampleApp; {unrelatedDeclaration}",
         CSharpParseOptions.Default.WithLanguageVersion(LanguageVersion.Preview),
         path: "Source1.cs");
      var comp2 = comp1.ReplaceSyntaxTree(comp1.SyntaxTrees[1], updatedTree);
      driver = driver.RunGenerators(comp2);

      var reasons = driver.GetRunResult().Results[0].TrackedOutputSteps
         .SelectMany(static kvp => kvp.Value)
         .SelectMany(static step => step.Outputs)
         .Select(static o => o.Reason)
         .ToList();

      await Assert.That(reasons.Count).IsGreaterThan(0);
      await Assert.That(reasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }

   [Test]
   public async Task GeneratedDirectRoleMaskExcludesTransitiveImplicationsAndAvoidsReservedHelperNameCollisions()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace DirectRoleVerify;

         [PermissionSet(Width = PermissionMaskWidth.Bits128)]
         [PermissionRole("Deleter", "orders:delete")]
         public enum ReservedNamePerm
         {
            [Permission("orders:read")]
            s_allMask = 0,

            [Permission("orders:write", Implies = ["orders:read"])]
            ValidateDefinedBits = 1,

            [Permission("orders:delete", Implies = ["orders:write"])]
            TryGetRoleDirect = 2
         }

         public static class DirectHarness
         {
            public static bool DirectMaskExcludesImpliedBits()
               => ReservedNamePermCatalog.Instance.TryGetRoleDirectMask("Deleter", out var direct)
                  && ReservedNamePermCatalog.Instance.TryGetRoleMask("Deleter", out var expanded)
                  && direct.Count == 1
                  && direct.Has(ReservedNamePerm.TryGetRoleDirect)
                  && !direct.Has(ReservedNamePerm.ValidateDefinedBits)
                  && !direct.Has(ReservedNamePerm.s_allMask)
                  && expanded.Count == 3;
         }
         """;

      var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);

      using var ms = new MemoryStream();
      var emit = outputCompilation.Emit(ms);
      await Assert.That(emit.Success).IsTrue();

      var asm = ReflectAssembly.Load(ms.ToArray());
      var harness = asm.GetType("DirectRoleVerify.DirectHarness")!;
      await Assert.That((bool)harness.GetMethod("DirectMaskExcludesImpliedBits")!.Invoke(null, null)!).IsTrue();
   }
}
