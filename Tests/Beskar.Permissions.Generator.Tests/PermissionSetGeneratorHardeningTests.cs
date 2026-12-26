using System.Globalization;
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Generator.Tests;

public sealed class PermissionSetGeneratorHardeningTests
{
   [Test]
   public async Task SiblingNestedEnumsCompileWithoutCollisionsForDefaultAndCustomMaskNames()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         public static class Billing
         {
            [PermissionSet]
            public enum Permissions
            {
               Read = 0,
               Write = 1
            }
         }

         public static class Orders
         {
            [PermissionSet]
            public enum Permissions
            {
               Read = 0,
               Write = 1
            }
         }

         public static class Alpha
         {
            [PermissionSet(MaskTypeName = "AlphaMask")]
            public enum Rights
            {
               View = 0
            }
         }

         public static class Beta
         {
            [PermissionSet(MaskTypeName = "BetaMask")]
            public enum Rights
            {
               View = 0
            }
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(4);
      await Assert.That(diagText).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task ContextualKeywordAndContainingOrConverterCollidingMaskTypeNamesReportBp0010()
   {
      string[] contextualKeywords = ["file", "var", "nint", "nuint", "scoped", "dynamic", "notnull", "unmanaged"];

      for (var i = 0; i < contextualKeywords.Length; i++)
      {
         var kw = contextualKeywords[i];
         var kwSource = $$"""
            using Beskar.Permissions.Contracts.Attributes;

            namespace SampleApp;

            [PermissionSet(MaskTypeName = "{{kw}}")]
            public enum KeywordCheckPerm
            {
               Read = 0
            }
            """;

         var (kwResult, _, _) = GeneratorTestHarness.Run(kwSource);
         await Assert.That(kwResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
         await Assert.That(kwResult.GeneratedTrees.Length).IsEqualTo(0);
      }

      const string containerCollisionSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         public static class OuterContainer
         {
            [PermissionSet(MaskTypeName = "OuterContainer")]
            public enum InnerPerm
            {
               Read = 0
            }
         }
         """;

      const string converterCollisionSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(MaskTypeName = "Foo")]
         public enum FooJsonConverter
         {
            Read = 0
         }
         """;

      var (containerResult, _, _) = GeneratorTestHarness.Run(containerCollisionSource);
      var (converterResult, _, _) = GeneratorTestHarness.Run(converterCollisionSource);

      await Assert.That(containerResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
      await Assert.That(containerResult.GeneratedTrees.Length).IsEqualTo(0);
      await Assert.That(converterResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
      await Assert.That(converterResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   public async Task UnicodeLineTerminatorsControlCharsAndObjectMemberNamesCompileWithoutWarnings()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Auditor", "inv:finalize", Description = "Role\u2028Line\u2029Break\u0085End\0")]
         public enum InvoicePermission
         {
            [Permission("inv:finalize", Description = "Desc\u2028Sep\u2029Para\u0085Nel\0Bell\u0007")]
            Finalize = 0,
            [Permission("inv:clone")]
            MemberwiseClone = 1,
            [Permission("inv:ref")]
            ReferenceEquals = 2
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagText).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task GeneratedMaskRejectsGhostBitsAndJsonConverterPrioritizesDeclaredScopes()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Bits128)]
         public enum GhostCheckPerm
         {
            [Permission("items:read")]
            Read = 0,
            [Permission("items:write")]
            Write = 1,
            [Permission("m1.AQ")]
            LiteralCompactScope = 5
         }
         """;

      var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);
      var errors = diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToList();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(errors.Count).IsEqualTo(0);

      using var peStream = new MemoryStream();
      var emitResult = outputCompilation.Emit(peStream);
      await Assert.That(emitResult.Success).IsTrue();

      peStream.Position = 0;
      var loadContext = new AssemblyLoadContext("GhostCheckContext", isCollectible: true);

      try
      {
         var assembly = loadContext.LoadFromStream(peStream);
         var maskType = assembly.GetType("SampleApp.GhostCheckPermMask", throwOnError: true)!;

         var tryParseString = maskType.GetMethod(
            "TryParse",
            BindingFlags.Public | BindingFlags.Static,
            [typeof(string), typeof(IFormatProvider), maskType.MakeByRefType()])!;

         var tryParseArgsGhostHex = new object?[] { "00000000000000000000000000000400", CultureInfo.InvariantCulture, null };
         var parsedGhostHex = (bool)tryParseString.Invoke(null, tryParseArgsGhostHex)!;
         await Assert.That(parsedGhostHex).IsFalse();

         var tryParseArgsGhostCompact = new object?[] { "m1.AAQ", CultureInfo.InvariantCulture, null };
         var parsedGhostCompact = (bool)tryParseString.Invoke(null, tryParseArgsGhostCompact)!;
         await Assert.That(parsedGhostCompact).IsFalse();

         var parseString = maskType.GetMethod(
            "Parse",
            BindingFlags.Public | BindingFlags.Static,
            [typeof(string), typeof(IFormatProvider)])!;

         var parseThrew = false;

         try
         {
            parseString.Invoke(null, ["m1.AAQ", CultureInfo.InvariantCulture]);
         }
         catch (TargetInvocationException ex) when (ex.InnerException is FormatException)
         {
            parseThrew = true;
         }

         await Assert.That(parseThrew).IsTrue();

         var jsonGhostThrew = false;

         try
         {
            _ = JsonSerializer.Deserialize("\"m1.AAQ\"", maskType);
         }
         catch (JsonException)
         {
            jsonGhostThrew = true;
         }

         await Assert.That(jsonGhostThrew).IsTrue();

         var fromDeclaredScope = JsonSerializer.Deserialize("\"m1.AQ\"", maskType)!;
         var expectedLiteralScope = maskType.GetProperty("LiteralCompactScope", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         await Assert.That(fromDeclaredScope).IsEqualTo(expectedLiteralScope);
      }
      finally
      {
         loadContext.Unload();
      }
   }

   [Test]
   public async Task EdgeCasesBitMinusOneMixedCasePrefixWildcardsTrailingUnderscoreBlankEntriesUlongAndNestedAttrWork()
   {
      const string validEdgeSource = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;

         namespace Beskar.Permissions.Contracts.Attributes
         {
            public static class FakeWrapper
            {
               [AttributeUsage(AttributeTargets.Field)]
               public sealed class PermissionAttribute : Attribute
               {
                  public PermissionAttribute(string name) { }
                  public int Bit { get; set; }
               }
            }
         }

         namespace SampleApp
         {
            [PermissionSet(Prefix = "app")]
            [PermissionRole("Ops", "APP:ORDERS:*")]
            public enum EdgePerm
            {
               [Permission("APP:orders:read", Bit = -1)]
               Read = 5,
               [Permission("app:Orders:write")]
               Write = 6,
               [global::Beskar.Permissions.Contracts.Attributes.FakeWrapper.Permission("ignored:fake", Bit = 999)]
               OrdersAudit_ = 7
            }
         }
         """;

      var (validResult, _, validDiagnostics) = GeneratorTestHarness.Run(validEdgeSource);
      var validErrors = validDiagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var validDiagText = string.Join(" | ", validErrors.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(validResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(validDiagText).IsEqualTo(string.Empty);

      var generatedCode = validResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(generatedCode.Contains("app:APP:", StringComparison.Ordinal)).IsFalse();
      await Assert.That(generatedCode.Contains("\"app:orders:audit\"", StringComparison.Ordinal)).IsTrue();
      await Assert.That(generatedCode.Contains("ignored:fake", StringComparison.Ordinal)).IsFalse();

      const string blankEntriesSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Admin", "*", Denies = [""])]
         public enum BlankDenyPerm
         {
            [Permission("items:read", Implies = ["   "])]
            Read = 0
         }
         """;

      var (blankResult, _, _) = GeneratorTestHarness.Run(blankEntriesSource);
      var bp0007Count = blankResult.Diagnostics.Count(static d => d.Id == "BP0007");
      await Assert.That(bp0007Count).IsGreaterThanOrEqualTo(1);
      await Assert.That(blankResult.GeneratedTrees.Length).IsEqualTo(0);

      const string blankDenyOnlySource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Admin", "*", Denies = ["  "])]
         public enum BlankDenyOnlyPerm
         {
            [Permission("items:read")]
            Read = 0
         }
         """;

      var (blankDenyOnlyResult, _, _) = GeneratorTestHarness.Run(blankDenyOnlySource);
      await Assert.That(blankDenyOnlyResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
      await Assert.That(blankDenyOnlyResult.GeneratedTrees.Length).IsEqualTo(0);

      const string ulongDupSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum UlongDupPerm : ulong
         {
            [Permission("a", Bit = 0)]
            A = ulong.MaxValue,
            [Permission("b", Bit = 1)]
            B = ulong.MaxValue
         }
         """;

      var (ulongResult, _, _) = GeneratorTestHarness.Run(ulongDupSource);
      var bp0004 = ulongResult.Diagnostics.FirstOrDefault(static d => d.Id == "BP0004");
      await Assert.That(bp0004).IsNotNull();
      await Assert.That(bp0004!.GetMessage().Contains("18446744073709551615", StringComparison.Ordinal)).IsTrue();
   }
}
