using Microsoft.CodeAnalysis;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Generator.Tests;

public sealed class PermissionSetGeneratorDiagnosticTests
{
   [Test]
   public async Task ReportsBp0001ForPrivateOrGenericContainedEnum()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         public sealed class GenericOuter<T>
         {
            [PermissionSet]
            public enum BadNested
            {
               One = 0
            }
         }

         public sealed class Outer
         {
            [PermissionSet]
            private enum PrivatePerm
            {
               One = 0
            }
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);
      var bp0001 = runResult.Diagnostics.Where(static d => d.Id == "BP0001").ToList();

      await Assert.That(bp0001.Count).IsEqualTo(2);
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }

   [Test]
   public async Task ReportsBp0002Bp0003Bp0004ForBitIndexErrors()
   {
      const string overflowSource = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Bits128)]
         public enum OverflowPerm
         {
            TooHigh = 128
         }
         """;

      const string negativeSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum NegativePerm
         {
            Bad = -1
         }
         """;

      const string duplicateBitSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum DupBitPerm
         {
            A = 5,
            [Permission(Bit = 5)]
            B = 6
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(overflowSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0002")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(negativeSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0003")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(duplicateBitSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0004")).IsTrue();
   }

   [Test]
   public async Task ReportsBp0005Bp0006Bp0010ForScopeAndMaskNameErrors()
   {
      const string dupScope = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum DupScopePerm
         {
            [Permission("orders:read")]
            A = 0,
            [Permission("ORDERS:READ")]
            B = 1
         }
         """;

      const string invalidScope = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum BadScopePerm
         {
            [Permission("orders:*")]
            A = 0
         }
         """;

      const string badMaskName = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(MaskTypeName = "123Invalid")]
         public enum BadMaskPerm
         {
            A = 0
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(dupScope).RunResult.Diagnostics.Any(static d => d.Id == "BP0005")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(invalidScope).RunResult.Diagnostics.Any(static d => d.Id == "BP0006")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(badMaskName).RunResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
   }

   [Test]
   public async Task ReportsBp0007Bp0008Bp0009Bp0011ForImplicationsAndRoles()
   {
      const string unknownRef = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum UnknownImpliesPerm
         {
            [Permission(Implies = ["DoesNotExist"])]
            A = 0
         }
         """;

      const string implicationCycle = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum ImplicationCyclePerm
         {
            [Permission(Implies = ["B"])]
            A = 0,
            [Permission(Implies = ["A"])]
            B = 1
         }
         """;

      const string roleCycle = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("R1", "a", Inherits = ["R2"])]
         [PermissionRole("R2", "a", Inherits = ["R1"])]
         public enum RoleCyclePerm
         {
            A = 0
         }
         """;

      const string dupRole = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Admin", "a")]
         [PermissionRole("admin", "a")]
         public enum DupRolePerm
         {
            A = 0
         }
         """;

      const string deprecatedInRole = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("Legacy", "OldPerm")]
         public enum DepRolePerm
         {
            [Obsolete("Deprecated")]
            OldPerm = 0
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(unknownRef).RunResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(implicationCycle).RunResult.Diagnostics.Any(static d => d.Id == "BP0008")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(roleCycle).RunResult.Diagnostics.Any(static d => d.Id == "BP0008")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(dupRole).RunResult.Diagnostics.Any(static d => d.Id == "BP0009")).IsTrue();

      var depRun = GeneratorTestHarness.Run(deprecatedInRole).RunResult;
      var bp0011 = depRun.Diagnostics.SingleOrDefault(static d => d.Id == "BP0011");
      await Assert.That(bp0011).IsNotNull();
      await Assert.That(bp0011!.Severity).IsEqualTo(DiagnosticSeverity.Warning);
      await Assert.That(depRun.GeneratedTrees.Length).IsEqualTo(1);
   }

   [Test]
   public async Task ReportsErrorsForFlagsEnumExplicitNegativeBitMaskCollisionAndBlankRoleName()
   {
      const string flagsSource = """
         using System;
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [Flags]
         [PermissionSet]
         public enum FlagsBadPerm
         {
            Read = 1,
            Write = 2
         }
         """;

      const string explicitNegativeBitSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum ExplicitNegativeBitPerm
         {
            [Permission("items:read", Bit = -5)]
            Read = 0
         }
         """;

      const string maskCollidesWithEnumSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(MaskTypeName = "SameNamePerm")]
         public enum SameNamePerm
         {
            Read = 0
         }
         """;

      const string blankRoleSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         [PermissionRole("   ", "read")]
         public enum BlankRolePerm
         {
            Read = 0
         }
         """;

      const string dupEnumValueSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum DupEnumValuePerm
         {
            [Permission("a", Bit = 0)]
            A = 0,
            [Permission("b", Bit = 1)]
            B = 0
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(flagsSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0001")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(explicitNegativeBitSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0003")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(maskCollidesWithEnumSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(blankRoleSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0007")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(dupEnumValueSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0004")).IsTrue();
   }

   [Test]
   public async Task ReportsErrorsForMalformedScopeColonsColonOnlyPrefixAndKeywordMaskTypeName()
   {
      const string leadingColonSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum LeadingColonPerm
         {
            [Permission(":read")]
            Read = 0
         }
         """;

      const string trailingColonSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum TrailingColonPerm
         {
            [Permission("orders:")]
            Read = 0
         }
         """;

      const string doubleColonSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum DoubleColonPerm
         {
            [Permission("orders::read")]
            Read = 0
         }
         """;

      const string colonOnlyPrefixSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(Prefix = ":::")]
         public enum ColonPrefixPerm
         {
            [Permission("orders:read")]
            Read = 0
         }
         """;

      const string keywordMaskNameSource = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet(MaskTypeName = "class")]
         public enum KeywordMaskPerm
         {
            Read = 0
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(leadingColonSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0006")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(trailingColonSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0006")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(doubleColonSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0006")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(colonOnlyPrefixSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0006")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(keywordMaskNameSource).RunResult.Diagnostics.Any(static d => d.Id == "BP0010")).IsTrue();
   }

   [Test]
   public async Task ReportsBp0002ForBits256CeilingAndBits512Overflow()
   {
      const string bits256Overflow = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Bits256)]
         public enum Overflow256Perm : ushort
         {
            TooHigh = 256
         }
         """;

      const string auto512Overflow = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         public enum OverflowAuto512Perm : ushort
         {
            TooHigh = 512
         }
         """;

      const string explicit512Overflow = """
         using Beskar.Permissions.Contracts.Attributes;
         using Beskar.Permissions.Contracts.Enums;

         namespace SampleApp;

         [PermissionSet(Width = PermissionMaskWidth.Bits512)]
         public enum OverflowExplicit512Perm : ushort
         {
            TooHigh = 512
         }
         """;

      await Assert.That(GeneratorTestHarness.Run(bits256Overflow).RunResult.Diagnostics.Any(static d => d.Id == "BP0002")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(auto512Overflow).RunResult.Diagnostics.Any(static d => d.Id == "BP0002")).IsTrue();
      await Assert.That(GeneratorTestHarness.Run(explicit512Overflow).RunResult.Diagnostics.Any(static d => d.Id == "BP0002")).IsTrue();
   }

   [Test]
   public async Task ReportsBp0001ForFileScopedEnumAndFileScopedContainingClass()
   {
      const string source = """
         using Beskar.Permissions.Contracts.Attributes;

         namespace SampleApp;

         [PermissionSet]
         file enum FileLocalPerm
         {
            Read = 0
         }

         file sealed class FileOuter
         {
            [PermissionSet]
            public enum NestedInFilePerm
            {
               Read = 0
            }
         }
         """;

      var (runResult, _, _) = GeneratorTestHarness.Run(source);
      var bp0001 = runResult.Diagnostics.Where(static d => d.Id == "BP0001").ToList();

      await Assert.That(bp0001.Count).IsEqualTo(2);
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(0);
   }
}
