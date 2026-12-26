using System.Globalization;
using Microsoft.CodeAnalysis;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Generator.Tests;

public sealed class PermissionSetGeneratorComprehensiveDiagnosticTests
{
   [Test]
   [Arguments("class")]
   [Arguments("struct")]
   [Arguments("int")]
   [Arguments("string")]
   [Arguments("void")]
   [Arguments("namespace")]
   [Arguments("public")]
   [Arguments("file")]
   [Arguments("var")]
   [Arguments("nint")]
   [Arguments("nuint")]
   [Arguments("scoped")]
   [Arguments("dynamic")]
   [Arguments("notnull")]
   [Arguments("unmanaged")]
   [Arguments("123Invalid")]
   [Arguments("Has-Dash")]
   [Arguments("Has Space")]
   [Arguments("Has.Dot")]
   [Arguments("MyPerm")]
   public async Task ReportsBp0010ForEveryInvalidKeywordContextualKeywordOrCollidingMaskTypeName(string badMaskName)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(MaskTypeName = "{{badMaskName}}")]
         public enum MyPerm
         {
            [Permission("a:read")]
            Read = 0
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("Bits128", 128)]
   [Arguments("Bits128", 255)]
   [Arguments("Bits256", 256)]
   [Arguments("Bits256", 511)]
   [Arguments("Bits512", 512)]
   [Arguments("Auto", 512)]
   [Arguments("Auto", 1024)]
   public async Task ReportsBp0002ForBitIndexExceedingConfiguredWidthCapacity(string widthName, int overflowBit)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.{{widthName}})]
         public enum OverflowPerm
         {
            [Permission("a:bad")]
            Bad = {{overflowBit.ToString(CultureInfo.InvariantCulture)}}
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0002")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments(-1, false)]
   [Arguments(-42, false)]
   [Arguments(-2, true)]
   [Arguments(-100, true)]
   public async Task ReportsBp0003ForNegativeEnumValueOrNegativeExplicitBit(int negativeValue, bool useExplicitBitProperty)
   {
      var valText = negativeValue.ToString(CultureInfo.InvariantCulture);
      var memberLine = useExplicitBitProperty
         ? $"[Permission(\"a:neg\", Bit = {valText})] Neg = 0"
         : $"[Permission(\"a:neg\")] Neg = {valText}";

      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum NegativePerm
         {
            {{memberLine}}
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0003")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments(0, 0)]
   [Arguments(63, 63)]
   [Arguments(127, 127)]
   [Arguments(255, 255)]
   [Arguments(511, 511)]
   public async Task ReportsBp0004ForDuplicateBitIndicesAcrossAllWidths(int bitA, int bitB)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum DupBitPerm
         {
            [Permission("a:one")]
            One = {{bitA.ToString(CultureInfo.InvariantCulture)}},

            [Permission("a:two")]
            Two = {{bitB.ToString(CultureInfo.InvariantCulture)}}
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0004")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("orders:read", "orders:read")]
   [Arguments("orders:read", "ORDERS:READ")]
   [Arguments("Orders:Read", "orders:read")]
   public async Task ReportsBp0005ForDuplicateScopeNamesCaseInsensitively(string scopeA, string scopeB)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum DupScopePerm
         {
            [Permission("{{scopeA}}")]
            A = 0,

            [Permission("{{scopeB}}")]
            B = 1
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0005")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("   ")]
   [Arguments("orders read")]
   [Arguments("orders,read")]
   [Arguments("orders:*")]
   [Arguments("*")]
   [Arguments("orders\tread")]
   [Arguments("orders\nread")]
   [Arguments("orders\rread")]
   [Arguments("orders\0read")]
   [Arguments("orders:read ")]
   [Arguments(" orders:read")]
   [Arguments(":leading")]
   [Arguments("trailing:")]
   public async Task ReportsBp0006ForEveryInvalidScopeNamePattern(string badScope)
   {
      var escaped = badScope
         .Replace("\t", "\\t", StringComparison.Ordinal)
         .Replace("\n", "\\n", StringComparison.Ordinal)
         .Replace("\r", "\\r", StringComparison.Ordinal)
         .Replace("\0", "\\0", StringComparison.Ordinal);
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum BadScopePerm
         {
            [Permission("{{escaped}}")]
            Bad = 0
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0006")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("Empty")]
   [Arguments("All")]
   [Arguments("BitCapacity")]
   [Arguments("IsEmpty")]
   [Arguments("Count")]
   [Arguments("RawMask")]
   [Arguments("Equals")]
   [Arguments("GetHashCode")]
   [Arguments("ToString")]
   [Arguments("Finalize")]
   [Arguments("MemberwiseClone")]
   [Arguments("ReferenceEquals")]
   [Arguments("TryParse")]
   [Arguments("Parse")]
   [Arguments("From")]
   public async Task DisambiguatesAllReservedStructMemberIdentifiersWithoutCompilationErrors(string reservedMemberName)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum ReservedMemberPerm
         {
            [Permission("a:ok")]
            {{reservedMemberName}} = 0
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
   }

   [Test]
   [Arguments("missing:perm")]
   [Arguments("UnknownMember")]
   [Arguments("missing:*")]
   [Arguments("")]
   [Arguments("   ")]
   public async Task ReportsBp0007ForUnknownOrBlankReferencesInImpliesRolesAndDenies(string badRef)
   {
      var impliesSource = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum BadImpliesPerm
         {
            [Permission("a:read", Implies = ["{{badRef}}"])]
            Read = 0
         }
         """;

      var roleSource = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("RoleA", "{{badRef}}")]
         public enum BadRolePerm
         {
            [Permission("a:read")]
            Read = 0
         }
         """;

      var denySource = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("RoleA", "a:read", Denies = ["{{badRef}}"])]
         public enum BadDenyPerm
         {
            [Permission("a:read")]
            Read = 0
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(impliesSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(roleSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(denySource).RunResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
   }

   [Test]
   [Arguments(true)]
   [Arguments(false)]
   public async Task ReportsBp0008ForDirectAndThreeHopCyclesInImpliesAndRoleInheritance(bool testRoleInheritance)
   {
      var source = testRoleInheritance
         ? """
           using Beskar.Permissions.Contracts.Attributes;

           namespace SampleApp;

           [PermissionSet]
           [PermissionRole("R1", "a:one", Inherits = ["R2"])]
           [PermissionRole("R2", "a:two", Inherits = ["R3"])]
           [PermissionRole("R3", "a:three", Inherits = ["R1"])]
           public enum RoleCyclePerm
           {
              [Permission("a:one")] One = 0,
              [Permission("a:two")] Two = 1,
              [Permission("a:three")] Three = 2
           }
           """
         : """
           using Beskar.Permissions.Contracts.Attributes;

           namespace SampleApp;

           [PermissionSet]
           public enum ImpliesCyclePerm
           {
              [Permission("a:one", Implies = ["a:two"])] One = 0,
              [Permission("a:two", Implies = ["a:three"])] Two = 1,
              [Permission("a:three", Implies = ["a:one"])] Three = 2
           }
           """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0008")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   [Arguments("Admin", "Admin")]
   [Arguments("Admin", "admin")]
   [Arguments("  Admin  ", "ADMIN")]
   public async Task ReportsBp0009ForDuplicateRoleNamesCaseInsensitively(string roleA, string roleB)
   {
      var source = $$"""
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("{{roleA}}", "a:read")]
         [PermissionRole("{{roleB}}", "a:write")]
         public enum DupRolePerm
         {
            [Permission("a:read")] Read = 0,
            [Permission("a:write")] Write = 1
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);

      await Assert.That(runResult.Diagnostics.Any(static d => d.Id == "BP0009")).IsTrue();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   public async Task ReportsBp0011WarningWhenRoleReferencesDeprecatedPermissionStillGeneratesCode()
   {
      const string source = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("LegacyRole", "legacy:op")]
         public enum DeprecatedPerm
         {
            [Obsolete("Use modern:op instead")]
            [Permission("legacy:op")]
            LegacyOp = 0,

            [Permission("modern:op")]
            ModernOp = 1
         }
         """;

      var (runResult, _, diagnostics) = GeneratorTestHarness.Run(source);
      var bp0011 = runResult.Diagnostics.SingleOrDefault(static d => d.Id == "BP0011");

      await Assert.That(bp0011).IsNotNull();
      await Assert.That(bp0011!.Severity).IsEqualTo(DiagnosticSeverity.Warning);
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);
      await Assert.That(diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Count()).IsEqualTo(0);
   }

   [Test]
   public async Task ReportsBp0001ForFlagsEnumAndBlankRoleName()
   {
      const string flagsEnum = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [Flags]
         [PermissionSet]
         public enum FlagsPerm
         {
            [Permission("a:one")]
            One = 1
         }
         """;

      const string blankRole = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("   ", "a:read")]
         public enum BlankRolePerm
         {
            [Permission("a:read")]
            Read = 0
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(flagsEnum).RunResult.Diagnostics.Any(static d => d.Id == "BP0001")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(blankRole).RunResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
   }
}
