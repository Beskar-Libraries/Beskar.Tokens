using System.Globalization;
using System.Text.Json;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionMask512Tests
{
   [Test]
   public async Task BitOperationsSpanAllEightLanesAcrossLowAndHighHalves()
   {
      int[] bits = [0, 63, 64, 127, 128, 191, 192, 255, 256, 319, 320, 383, 384, 447, 448, 511];
      var mask = PermissionMask512.Empty;

      for (var i = 0; i < bits.Length; i++)
      {
         mask = mask.WithBit(bits[i]);
      }

      await Assert.That(mask.IsEmpty).IsFalse();
      await Assert.That(mask.Count).IsEqualTo(bits.Length);
      await Assert.That(mask.LowMask.Count).IsEqualTo(8);
      await Assert.That(mask.HighMask.Count).IsEqualTo(8);

      for (var i = 0; i < bits.Length; i++)
      {
         await Assert.That(mask.HasBit(bits[i])).IsTrue();
      }

      await Assert.That(mask.HasBit(1)).IsFalse();
      await Assert.That(mask.HasBit(254)).IsFalse();
      await Assert.That(mask.HasBit(257)).IsFalse();
      await Assert.That(mask.HasBit(510)).IsFalse();
      await Assert.That(mask.HasBit(-1)).IsFalse();
      await Assert.That(mask.HasBit(512)).IsFalse();

      var cleared = mask.WithoutBit(256).WithoutBit(511);
      await Assert.That(cleared.Count).IsEqualTo(bits.Length - 2);
      await Assert.That(cleared.HasBit(256)).IsFalse();
      await Assert.That(cleared.HasBit(511)).IsFalse();
      await Assert.That(mask.HasAll(cleared)).IsTrue();
      await Assert.That(cleared.IsSubsetOf(mask)).IsTrue();
      await Assert.That(mask.Except(cleared)).IsEqualTo(PermissionMask512.FromBit(256) | PermissionMask512.FromBit(511));
      await Assert.That(mask.Intersect(PermissionMask512.FromBit(511))).IsEqualTo(PermissionMask512.FromBit(511));
      await Assert.That(mask.SymmetricExcept(mask).IsEmpty).IsTrue();
      await Assert.That((~PermissionMask512.Empty)).IsEqualTo(PermissionMask512.AllBits);
      await Assert.That(PermissionMask512.AllBits.Count).IsEqualTo(512);
   }

   [Test]
   public async Task LowAndHighFlags256PairRoundTripPreservesExactBits()
   {
      var original = PermissionMask512.FromBit(0)
         | PermissionMask512.FromBit(129)
         | PermissionMask512.FromBit(255)
         | PermissionMask512.FromBit(256)
         | PermissionMask512.FromBit(400)
         | PermissionMask512.FromBit(511);

      var (low, high) = original.ToFlags256Pair();
      var rebuilt = PermissionMask512.FromFlags256Pair(low, high);
      var fromSubMasks = new PermissionMask512(original.LowMask, original.HighMask);

      await Assert.That(rebuilt).IsEqualTo(original);
      await Assert.That(fromSubMasks).IsEqualTo(original);
      await Assert.That(original.LowMask.HasBit(0)).IsTrue();
      await Assert.That(original.LowMask.HasBit(255)).IsTrue();
      await Assert.That(original.HighMask.HasBit(0)).IsTrue();
      await Assert.That(original.HighMask.HasBit(255)).IsTrue();
   }

   [Test]
   public async Task CompactBase64UrlHexAndBinaryCodecsRoundTripAndRejectMalformedInput()
   {
      var emptyCompact = PermissionMask512.Empty.ToCompactString();
      await Assert.That(emptyCompact).IsEqualTo("m3.");
      await Assert.That(PermissionMask512.TryParseCompact(emptyCompact.AsSpan(), out var parsedEmpty)).IsTrue();
      await Assert.That(parsedEmpty.IsEmpty).IsTrue();

      var allCompact = PermissionMask512.AllBits.ToCompactString();
      await Assert.That(allCompact.StartsWith("m3.", StringComparison.Ordinal)).IsTrue();
      await Assert.That(allCompact.Length).IsEqualTo(3 + 86);
      await Assert.That(PermissionMask512.TryParse(allCompact, CultureInfo.InvariantCulture, out var parsedAll)).IsTrue();
      await Assert.That(parsedAll).IsEqualTo(PermissionMask512.AllBits);

      var mixed = PermissionMask512.FromBit(0) | PermissionMask512.FromBit(255) | PermissionMask512.FromBit(256) | PermissionMask512.FromBit(511);
      var hex = mixed.ToString("x", CultureInfo.InvariantCulture);
      var upperHex = mixed.ToString("X", CultureInfo.InvariantCulture);
      var compact = mixed.ToString("c", CultureInfo.InvariantCulture);

      await Assert.That(hex.Length).IsEqualTo(128);
      await Assert.That(upperHex.Length).IsEqualTo(128);
      await Assert.That(PermissionMask512.Parse(hex, CultureInfo.InvariantCulture)).IsEqualTo(mixed);
      await Assert.That(PermissionMask512.Parse(upperHex, CultureInfo.InvariantCulture)).IsEqualTo(mixed);
      await Assert.That(PermissionMask512.Parse(compact, CultureInfo.InvariantCulture)).IsEqualTo(mixed);

      var bytes = new byte[64];
      var wroteBytes = mixed.TryWriteBytes(bytes);
      var readBytes = PermissionMask512.TryReadBytes(bytes, out var fromBytes);
      var readShort = PermissionMask512.TryReadBytes(bytes.AsSpan(0, 63), out _);

      await Assert.That(wroteBytes).IsTrue();
      await Assert.That(readBytes).IsTrue();
      await Assert.That(fromBytes).IsEqualTo(mixed);
      await Assert.That(readShort).IsFalse();

      await Assert.That(PermissionMask512.TryParseCompact("m1.AQ".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask512.TryParseCompact("m2.AQ".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask512.TryParseCompact("m3.AA".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask512.TryParseCompact("m3.AQA".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask512.TryParseCompact("m3.AQ==".AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask512.TryParse("0".PadLeft(127, '0'), CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task Generated512MaskSupportsCrossHalfImplicationsJsonConverterAndRoleResolution()
   {
      var catalog = Enterprise512PermissionCatalog.Instance;
      var expanded = catalog.ExpandImplications(Enterprise512PermissionMask.Lane7Max);

      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane7Max)).IsTrue();
      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane4Start)).IsTrue();
      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane3End)).IsTrue();
      await Assert.That(expanded.HasAll(Enterprise512PermissionMask.Lane0Start)).IsTrue();
      await Assert.That(expanded.LowMask.Count).IsEqualTo(2);
      await Assert.That(expanded.HighMask.Count).IsEqualTo(2);

      var json = JsonSerializer.Serialize(expanded);
      var deserialized = JsonSerializer.Deserialize<Enterprise512PermissionMask>(json);
      await Assert.That(deserialized).IsEqualTo(expanded);

      var roleStore = new InMemoryRolePermissionStore<Enterprise512PermissionMask>(catalog);
      var engine = new PermissionPolicyEngine<Enterprise512PermissionMask>(catalog);

      roleStore.ResolveRolesWithDenies(["CrossHalfOperator"], out var grants, out var denies);
      var ctx = new PrincipalPermissionContext<Enterprise512PermissionMask>(
         "user:op",
         "acme",
         grants | Enterprise512PermissionMask.Lane5Mid,
         denies);

      var lowReq = ctx.CreateRequest(Enterprise512PermissionMask.Lane0Start);
      var highReq = ctx.CreateRequest(Enterprise512PermissionMask.Lane7Max);
      var deniedReq = ctx.CreateRequest(Enterprise512PermissionMask.Lane5Mid);

      await Assert.That(engine.Evaluate(in lowReq).IsAllowed).IsTrue();
      await Assert.That(engine.Evaluate(in highReq).IsAllowed).IsTrue();
      await Assert.That(engine.Evaluate(in deniedReq).DenyReason).IsEqualTo(PermissionDenyReason.ExplicitlyDenied);
   }

   [Test]
   public async Task Generated512MaskRejectsInvalidBitIndices()
   {
      var threwNeg = false;
      var threwHigh = false;

      try
      {
         _ = PermissionMask512.FromBit(-1);
      }
      catch (ArgumentOutOfRangeException)
      {
         threwNeg = true;
      }

      try
      {
         _ = PermissionMask512.FromBit(512);
      }
      catch (ArgumentOutOfRangeException)
      {
         threwHigh = true;
      }

      await Assert.That(threwNeg).IsTrue();
      await Assert.That(threwHigh).IsTrue();
   }
}
