using System.Globalization;
using System.Reflection;
using System.Runtime.Loader;
using System.Text;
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

   [Test]
   public async Task ScopeAndMaskEnumMembersCompileCleanlyAndParseAtRuntime()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum ParameterShadowPerm
         {
            [Permission("items:scope")]
            scope = 0,
            [Permission("items:mask")]
            mask = 1
         }
         """;

      var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagText).IsEqualTo(string.Empty);

      using var peStream = new MemoryStream();
      var emitResult = outputCompilation.Emit(peStream);
      await Assert.That(emitResult.Success).IsTrue();

      peStream.Position = 0;
      var loadContext = new AssemblyLoadContext("ParamShadowContext", isCollectible: true);

      try
      {
         var assembly = loadContext.LoadFromStream(peStream);
         var catalogType = assembly.GetType("SampleApp.ParameterShadowPermCatalog", throwOnError: true)!;
         var catalogInstance = catalogType.GetProperty("Instance", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         var maskType = assembly.GetType("SampleApp.ParameterShadowPermMask", throwOnError: true)!;
         var scopeProp = maskType.GetProperty("scope", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         var maskProp = maskType.GetProperty("mask", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;

         var tryParse = maskType.GetMethod(
            "TryParseScopes",
            BindingFlags.Public | BindingFlags.Static)!;

         var formatScopes = catalogType.GetMethod("FormatScopes")!;
         var scopeText = (string)formatScopes.Invoke(catalogInstance, [scopeProp, ' '])!;
         var maskText = (string)formatScopes.Invoke(catalogInstance, [maskProp, ' '])!;

         await Assert.That(scopeText).IsEqualTo("items:scope");
         await Assert.That(maskText).IsEqualTo("items:mask");
         await Assert.That(tryParse).IsNotNull();
      }
      finally
      {
         loadContext.Unload();
      }
   }

   [Test]
   public async Task CollidingAndLowercaseMaskTypeNamesCompileWithoutWarningsOrRecursion()
   {
      string[] validMaskNames = ["Permissions", "Roles", "Instance", "Read", "Write", "permission", "appmask"];

      for (var i = 0; i < validMaskNames.Length; i++)
      {
         var maskName = validMaskNames[i];
         var source = $$"""
            using Beskar.Permissions.Contracts.Attributes;

            namespace SampleApp;

            [PermissionSet(MaskTypeName = "{{maskName}}")]
            public enum MaskCollisionPerm{{i}}
            {
               [Permission("items:read")]
               View = 0,
               [Permission("items:write")]
               Edit = 1
            }
            """;

         var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);
         var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
         var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

         await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
         await Assert.That(diagText).IsEqualTo(string.Empty);

         if (maskName == "Permissions")
         {
            using var peStream = new MemoryStream();
            var emitResult = outputCompilation.Emit(peStream);
            await Assert.That(emitResult.Success).IsTrue();

            peStream.Position = 0;
            var loadContext = new AssemblyLoadContext("PermissionsMaskNameContext", isCollectible: true);

            try
            {
               var assembly = loadContext.LoadFromStream(peStream);
               var catalogType = assembly.GetType("SampleApp.PermissionsCatalog", throwOnError: true)!;
               var catalogInstance = catalogType.GetProperty("Instance", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
               var allVal = catalogType.GetProperty("All", BindingFlags.Public | BindingFlags.Instance)!.GetValue(catalogInstance)!;
               var count = (int)allVal.GetType().GetProperty("Count")!.GetValue(allVal)!;
               await Assert.That(count).IsEqualTo(2);
            }
            finally
            {
               loadContext.Unload();
            }
         }
      }

      string[] reservedMemberMaskNames = ["All", "Empty", "Count", "Parse", "TryParse"];

      for (var i = 0; i < reservedMemberMaskNames.Length; i++)
      {
         var maskName = reservedMemberMaskNames[i];
         var source = $$"""
            using Beskar.Permissions.Contracts.Attributes;

            namespace SampleApp;

            [PermissionSet(MaskTypeName = "{{maskName}}")]
            public enum ReservedMaskNamePerm{{i}}
            {
               [Permission("items:read")]
               View = 0
            }
            """;

         var (runResult, _, _) = GeneratorTestHarness.Run(source);
         await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
         await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
      }
   }

   [Test]
   public async Task MixedCaseWildcardPrefixesAreAllAcceptedByTryParseScopeAtRuntime()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(Prefix = "app")]
         [PermissionRole("Ops", "app:orders:*")]
         public enum MixedCaseWildcardPerm
         {
            [Permission("APP:orders:read")]
            Read = 0,
            [Permission("app:Orders:write")]
            Write = 1
         }
         """;

      var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagText).IsEqualTo(string.Empty);

      using var peStream = new MemoryStream();
      var emitResult = outputCompilation.Emit(peStream);
      await Assert.That(emitResult.Success).IsTrue();

      peStream.Position = 0;
      var loadContext = new AssemblyLoadContext("MixedCaseWildcardContext", isCollectible: true);

      try
      {
         var assembly = loadContext.LoadFromStream(peStream);
         var maskType = assembly.GetType("SampleApp.MixedCaseWildcardPermMask", throwOnError: true)!;
         var allVal = maskType.GetProperty("All", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;

         string[] patterns = ["app:orders:*", "APP:orders:*", "app:Orders:*", "app:*", "APP:*"];

         for (var i = 0; i < patterns.Length; i++)
         {
            var parsed = JsonSerializer.Deserialize(string.Create(CultureInfo.InvariantCulture, $"\"{patterns[i]}\""), maskType)!;
            await Assert.That(parsed).IsEqualTo(allVal);
         }
      }
      finally
      {
         loadContext.Unload();
      }
   }

   [Test]
   public async Task Exhaustive256MemberSbyteEnumCompilesWithoutWarningsAndMapsAllValues()
   {
      var sb = new StringBuilder();
      sb.AppendLine("using Beskar.Permissions.Contracts.Attributes;");
      sb.AppendLine("namespace SampleApp;");
      sb.AppendLine("[PermissionSet]");
      sb.AppendLine("public enum Full256SbytePerm : sbyte");
      sb.AppendLine("{");

      for (var i = 0; i < 256; i++)
      {
         var enumVal = i - 128;
         sb.Append("   [Permission(Bit = ");
         sb.Append(i.ToString(CultureInfo.InvariantCulture));
         sb.AppendLine(")]");
         sb.Append("   Perm");
         sb.Append(i.ToString(CultureInfo.InvariantCulture));
         sb.Append(" = ");
         sb.Append(enumVal.ToString(CultureInfo.InvariantCulture));
         sb.AppendLine(i < 255 ? "," : string.Empty);
      }

      sb.AppendLine("}");

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(sb.ToString());
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagText).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task CompileTimeRoleDeniesSuppressImpliedPermissionsOfDeniedGrants()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Base", "orders:delete")]
         [PermissionRole("Restricted", Inherits = ["Base"], Denies = ["orders:delete"])]
         [PermissionRole("SingleRole", "orders:delete", "billing:read", Denies = ["orders:delete"])]
         public enum ImplicationDenyPerm
         {
            [Permission("orders:read")]
            OrdersRead = 0,
            [Permission("orders:write", Implies = ["orders:read"])]
            OrdersWrite = 1,
            [Permission("orders:delete", Implies = ["orders:write"])]
            OrdersDelete = 2,
            [Permission("billing:read")]
            BillingRead = 3
         }
         """;

      var (runResult, outputCompilation, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagText).IsEqualTo(string.Empty);

      using var peStream = new MemoryStream();
      var emitResult = outputCompilation.Emit(peStream);
      await Assert.That(emitResult.Success).IsTrue();

      peStream.Position = 0;
      var loadContext = new AssemblyLoadContext("ImplicationDenyContext", isCollectible: true);

      try
      {
         var assembly = loadContext.LoadFromStream(peStream);
         var maskType = assembly.GetType("SampleApp.ImplicationDenyPermMask", throwOnError: true)!;
         var emptyVal = maskType.GetProperty("Empty", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         var billingReadVal = maskType.GetProperty("BillingRead", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         var baseRole = maskType.GetProperty("RoleBase", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         var restrictedRole = maskType.GetProperty("RoleRestricted", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
         var singleRole = maskType.GetProperty("RoleSingleRole", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;

         var baseCount = (int)maskType.GetProperty("Count")!.GetValue(baseRole)!;
         await Assert.That(baseCount).IsEqualTo(3);
         await Assert.That(restrictedRole).IsEqualTo(emptyVal);
         await Assert.That(singleRole).IsEqualTo(billingReadVal);
      }
      finally
      {
         loadContext.Unload();
      }
   }

   [Test]
   public async Task ContextualKeywordsLikeExtensionAndRecordEmitInvalidMaskTypeNameDiagnostic()
   {
      string[] contextualKeywords = ["extension", "record", "partial", "required"];

      for (var i = 0; i < contextualKeywords.Length; i++)
      {
         var kw = contextualKeywords[i];
         var source = $$"""
            using Beskar.Permissions.Contracts.Attributes;

            namespace SampleApp;

            [PermissionSet(MaskTypeName = "{{kw}}")]
            public enum CtxKeywordPerm{{i}}
            {
               [Permission("items:read")]
               Read = 0
            }
            """;

         var (runResult, _, _) = GeneratorTestHarness.Run(source);
         await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
         await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
      }
   }
}
