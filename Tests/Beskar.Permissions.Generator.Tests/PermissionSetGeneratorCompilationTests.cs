using System.Globalization;
using System.Text;
using Microsoft.CodeAnalysis;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Generator.Tests;

public sealed class PermissionSetGeneratorCompilationTests
{
   [Test]
   public async Task GeneratesFlags128MaskCatalogJsonConverterAndRolesWithoutWarnings()
   {
      const string source = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Auto, Prefix = "app")]
         [PermissionRole("Viewer", "app:orders:read")]
         [PermissionRole("Admin", "*", Denies = ["app:danger:nuke"])]
         public enum OrderPermission
         {
            [Permission("orders:read", Description = "Read orders")]
            OrdersRead = 0,

            [Permission("orders:write", Implies = ["OrdersRead"])]
            OrdersWrite = 1,

            [Obsolete("Legacy")]
            [Permission("danger:nuke", Bit = 127)]
            DangerNuke = 127
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(errorsAndWarnings.Count).IsEqualTo(0);

      var text = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(text.Contains("PermissionMask128", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("Flags128", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("RoleViewer", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("RoleAdmin", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("RoleAdminDenies", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("TryGetRoleDenies", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("TryGetDescriptor", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("WildcardAppOrders", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("OrderPermissionMaskJsonConverter", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("OrderPermissionCatalog", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   public async Task AutoPromotesToFlags256WhenBitIndexReaches128()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum HugePermission
         {
            Read = 0,
            ManageAll = 255
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);
      var errors = diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToList();

      await Assert.That(errors.Count).IsEqualTo(0);
      var text = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(text.Contains("PermissionMask256", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("Flags256", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   public async Task CompilesCleanlyWithNullableDisabledNoImplicitUsingsNestedEnumAndObsoleteMembers()
   {
      const string source = """
         namespace SampleApp
         {
            public static class Container
            {
               [global::Beskar.Permissions.Contracts.Attributes.PermissionSet(MaskTypeName = "CustomNestedMask")]
               public enum NestedPerm
               {
                  [global::System.Obsolete("Old")]
                  Alpha = 0,
                  Beta = 64
               }
            }
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source, NullableContextOptions.Disable);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(errorsAndWarnings.Count).IsEqualTo(0);
      await Assert.That(runResult.GeneratedTrees[0].GetText().ToString().Contains("readonly struct CustomNestedMask", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   public async Task CompilesKeywordEnumMembersReservedStructNamesCollidingWildcardsAndFull256BitEnum()
   {
      const string keywordAndCollisionSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Admin", "api-v1:*", "api_v1:*")]
         public enum TrickyPerm
         {
            [Permission("api-v1:read")]
            @event = 0,
            [Permission("api_v1:write")]
            @default = 1,
            [Permission("core:all")]
            All = 2,
            [Permission("core:empty")]
            Empty = 3,
            [Permission("core:count")]
            Count = 4
         }
         """;

      var (trickyResult, _, trickyDiagnostics) = GeneratorTestHarness.Run(keywordAndCollisionSource);
      var trickyErrors = trickyDiagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();

      await Assert.That(trickyResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(trickyErrors.Count).IsEqualTo(0);

      var trickyCode = trickyResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(trickyCode.Contains("public static TrickyPermMask @event =>", StringComparison.Ordinal)).IsTrue();
      await Assert.That(trickyCode.Contains("public static TrickyPermMask @default =>", StringComparison.Ordinal)).IsTrue();
      await Assert.That(trickyCode.Contains("public static TrickyPermMask PermissionAll =>", StringComparison.Ordinal)).IsTrue();

      var sb = new StringBuilder();
      sb.AppendLine("using Beskar.Permissions.Contracts.Attributes;");
      sb.AppendLine("namespace SampleApp;");
      sb.AppendLine("[PermissionSet]");
      sb.AppendLine("public enum Full256Perm : byte");
      sb.AppendLine("{");

      for (var i = 0; i < 256; i++)
      {
         sb.Append("   Perm");
         sb.Append(i.ToString(CultureInfo.InvariantCulture));
         sb.Append(" = ");
         sb.Append(i.ToString(CultureInfo.InvariantCulture));
         sb.AppendLine(i < 255 ? "," : string.Empty);
      }

      sb.AppendLine("}");

      var (fullResult, _, fullDiagnostics) = GeneratorTestHarness.Run(sb.ToString());
      var fullErrors = fullDiagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();

      await Assert.That(fullResult.GeneratedTrees.Length).IsEqualTo(1);
      var fullDiagText = string.Join(" | ", fullErrors.Select(static d => $"{d.Id}: {d.GetMessage()}"));
      await Assert.That(fullDiagText).IsEqualTo(string.Empty);
      await Assert.That(fullResult.GeneratedTrees[0].GetText().ToString().Contains("Flags256", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   public async Task AutoPromotesToFlags512WhenBitIndexReaches256AndGeneratesLowHighHelpers()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Auto)]
         [PermissionRole("Operator", "low:read", "high:attest", Denies = ["high:nuke"])]
         public enum EnterprisePerm : ushort
         {
            [Permission("low:read")]
            LowRead = 0,
            [Permission("low:edge", Implies = ["low:read"])]
            LowEdge = 255,
            [Permission("high:start", Implies = ["low:edge"])]
            HighStart = 256,
            [Permission("high:attest", Implies = ["high:start"])]
            HighAttest = 510,
            [Permission("high:nuke")]
            HighNuke = 511
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));
      await Assert.That(diagText).IsEqualTo(string.Empty);

      var text = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(text.Contains("PermissionMask512", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("LowMask", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("HighMask", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("ToFlags256Pair", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("FromFlags256Pair", StringComparison.Ordinal)).IsTrue();
      await Assert.That(text.Contains("EnterprisePermMaskJsonConverter", StringComparison.Ordinal)).IsTrue();
   }

   [Test]
   public async Task CompilesFull512BitEnumAndExplicitBits512WithNullableDisabled()
   {
      var sb = new StringBuilder();
      sb.AppendLine("using Beskar.Permissions.Contracts.Attributes;");
      sb.AppendLine("using Beskar.Permissions.Contracts.Enums;");
      sb.AppendLine("namespace SampleApp;");
      sb.AppendLine("[PermissionSet(Width = PermissionMaskWidth.Bits512)]");
      sb.AppendLine("public enum Full512Perm : ushort");
      sb.AppendLine("{");

      for (var i = 0; i < 512; i++)
      {
         sb.Append("   Perm");
         sb.Append(i.ToString(CultureInfo.InvariantCulture));
         sb.Append(" = ");
         sb.Append(i.ToString(CultureInfo.InvariantCulture));
         sb.AppendLine(i < 511 ? "," : string.Empty);
      }

      sb.AppendLine("}");

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(sb.ToString(), NullableContextOptions.Disable);
      var errorsAndWarnings = diagnostics.Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning).ToList();

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      var diagText = string.Join(" | ", errorsAndWarnings.Select(static d => $"{d.Id}: {d.GetMessage()}"));
      await Assert.That(diagText).IsEqualTo(string.Empty);
      await Assert.That(runResult.GeneratedTrees[0].GetText().ToString().Contains("PermissionMask512", StringComparison.Ordinal)).IsTrue();
   }
}
