using System.Globalization;
using System.Text.Json;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionPrimitivesAndScopeComprehensiveTests
{
   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(31)]
   [Arguments(32)]
   [Arguments(63)]
   [Arguments(64)]
   [Arguments(95)]
   [Arguments(126)]
   [Arguments(127)]
   public async Task PermissionMask128BitOperationsBytesCompactAndHexRoundTrip(int bitIndex)
   {
      var single = PermissionMask128.FromBit(bitIndex);
      var viaWith = PermissionMask128.Empty.WithBit(bitIndex);

      await Assert.That(single).IsEqualTo(viaWith);
      await Assert.That(single.IsEmpty).IsFalse();
      await Assert.That(single.Count).IsEqualTo(1);
      await Assert.That(single.HasBit(bitIndex)).IsTrue();
      await Assert.That(single.HasBit(bitIndex == 0 ? 1 : 0)).IsFalse();
      await Assert.That(single.WithoutBit(bitIndex).IsEmpty).IsTrue();
      await Assert.That(single.HasAll(single)).IsTrue();
      await Assert.That(single.HasAny(single)).IsTrue();
      await Assert.That(single.HasAny(PermissionMask128.Empty)).IsFalse();
      await Assert.That(single.HasNone(single)).IsFalse();
      await Assert.That(single.HasNone(PermissionMask128.Empty)).IsTrue();
      await Assert.That(single.Overlaps(single)).IsTrue();
      await Assert.That(single.IsSubsetOf(PermissionMask128.AllBits)).IsTrue();

      var bytes = new byte[16];
      await Assert.That(single.TryWriteBytes(bytes)).IsTrue();
      await Assert.That(PermissionMask128.TryReadBytes(bytes, out var fromBytes)).IsTrue();
      await Assert.That(fromBytes).IsEqualTo(single);

      var compact = single.ToCompactString();
      await Assert.That(compact.StartsWith("m1.", StringComparison.Ordinal)).IsTrue();
      await Assert.That(PermissionMask128.TryParseCompact(compact.AsSpan(), out var fromCompact)).IsTrue();
      await Assert.That(fromCompact).IsEqualTo(single);
      await Assert.That(PermissionMask128.Parse(compact, CultureInfo.InvariantCulture)).IsEqualTo(single);

      var hexLower = single.ToString("x", CultureInfo.InvariantCulture);
      var hexUpper = single.ToString("X", CultureInfo.InvariantCulture);
      await Assert.That(hexLower.Length).IsEqualTo(32);
      await Assert.That(hexUpper.Length).IsEqualTo(32);
      await Assert.That(PermissionMask128.Parse(hexLower, CultureInfo.InvariantCulture)).IsEqualTo(single);
      await Assert.That(PermissionMask128.Parse(hexUpper, CultureInfo.InvariantCulture)).IsEqualTo(single);
   }

   [Test]
   [Arguments(0)]
   [Arguments(63)]
   [Arguments(64)]
   [Arguments(127)]
   [Arguments(128)]
   [Arguments(191)]
   [Arguments(192)]
   [Arguments(254)]
   [Arguments(255)]
   public async Task PermissionMask256BitOperationsBytesCompactAndHexRoundTrip(int bitIndex)
   {
      var single = PermissionMask256.FromBit(bitIndex);
      var viaWith = PermissionMask256.Empty.WithBit(bitIndex);

      await Assert.That(single).IsEqualTo(viaWith);
      await Assert.That(single.Count).IsEqualTo(1);
      await Assert.That(single.HasBit(bitIndex)).IsTrue();
      await Assert.That(single.WithoutBit(bitIndex).IsEmpty).IsTrue();
      await Assert.That(single.HasAny(PermissionMask256.Empty)).IsFalse();

      var bytes = new byte[32];
      await Assert.That(single.TryWriteBytes(bytes)).IsTrue();
      await Assert.That(PermissionMask256.TryReadBytes(bytes, out var fromBytes)).IsTrue();
      await Assert.That(fromBytes).IsEqualTo(single);

      var compact = single.ToCompactString();
      await Assert.That(compact.StartsWith("m2.", StringComparison.Ordinal)).IsTrue();
      await Assert.That(PermissionMask256.TryParseCompact(compact.AsSpan(), out var fromCompact)).IsTrue();
      await Assert.That(fromCompact).IsEqualTo(single);

      var hex = single.ToString("x", CultureInfo.InvariantCulture);
      await Assert.That(hex.Length).IsEqualTo(64);
      await Assert.That(PermissionMask256.Parse(hex, CultureInfo.InvariantCulture)).IsEqualTo(single);
   }

   [Test]
   [Arguments(0)]
   [Arguments(63)]
   [Arguments(64)]
   [Arguments(127)]
   [Arguments(128)]
   [Arguments(255)]
   [Arguments(256)]
   [Arguments(319)]
   [Arguments(320)]
   [Arguments(383)]
   [Arguments(448)]
   [Arguments(511)]
   public async Task PermissionMask512BitOperationsBytesCompactAndHexRoundTrip(int bitIndex)
   {
      var single = PermissionMask512.FromBit(bitIndex);
      var viaWith = PermissionMask512.Empty.WithBit(bitIndex);

      await Assert.That(single).IsEqualTo(viaWith);
      await Assert.That(single.Count).IsEqualTo(1);
      await Assert.That(single.HasBit(bitIndex)).IsTrue();
      await Assert.That(single.WithoutBit(bitIndex).IsEmpty).IsTrue();
      await Assert.That(single.HasAny(PermissionMask512.Empty)).IsFalse();

      var bytes = new byte[64];
      await Assert.That(single.TryWriteBytes(bytes)).IsTrue();
      await Assert.That(PermissionMask512.TryReadBytes(bytes, out var fromBytes)).IsTrue();
      await Assert.That(fromBytes).IsEqualTo(single);

      var compact = single.ToCompactString();
      await Assert.That(compact.StartsWith("m3.", StringComparison.Ordinal)).IsTrue();
      await Assert.That(PermissionMask512.TryParseCompact(compact.AsSpan(), out var fromCompact)).IsTrue();
      await Assert.That(fromCompact).IsEqualTo(single);

      var hex = single.ToString("x", CultureInfo.InvariantCulture);
      await Assert.That(hex.Length).IsEqualTo(128);
      await Assert.That(PermissionMask512.Parse(hex, CultureInfo.InvariantCulture)).IsEqualTo(single);
   }

   [Test]
   [Arguments(-1)]
   [Arguments(128)]
   [Arguments(256)]
   public async Task PermissionMask128RejectsOutOfRangeBits(int badBit)
   {
      var threwFrom = false;
      var threwWith = false;
      var threwWithout = false;

      try { _ = PermissionMask128.FromBit(badBit); } catch (ArgumentOutOfRangeException) { threwFrom = true; }
      try { _ = PermissionMask128.Empty.WithBit(badBit); } catch (ArgumentOutOfRangeException) { threwWith = true; }
      try { _ = PermissionMask128.Empty.WithoutBit(badBit); } catch (ArgumentOutOfRangeException) { threwWithout = true; }

      await Assert.That(threwFrom).IsTrue();
      await Assert.That(threwWith).IsTrue();
      await Assert.That(threwWithout).IsTrue();
      await Assert.That(PermissionMask128.AllBits.HasBit(badBit)).IsFalse();
   }

   [Test]
   [Arguments(-1)]
   [Arguments(256)]
   [Arguments(512)]
   public async Task PermissionMask256RejectsOutOfRangeBits(int badBit)
   {
      var threw = false;

      try { _ = PermissionMask256.FromBit(badBit); } catch (ArgumentOutOfRangeException) { threw = true; }

      await Assert.That(threw).IsTrue();
      await Assert.That(PermissionMask256.AllBits.HasBit(badBit)).IsFalse();
   }

   [Test]
   [Arguments(-1)]
   [Arguments(512)]
   [Arguments(1024)]
   public async Task PermissionMask512RejectsOutOfRangeBits(int badBit)
   {
      var threw = false;

      try { _ = PermissionMask512.FromBit(badBit); } catch (ArgumentOutOfRangeException) { threw = true; }

      await Assert.That(threw).IsTrue();
      await Assert.That(PermissionMask512.AllBits.HasBit(badBit)).IsFalse();
   }

   [Test]
   [Arguments("")]
   [Arguments("m2.AQ")]
   [Arguments("m3.AQ")]
   [Arguments("m1.AA")]
   [Arguments("m1.AQ==")]
   [Arguments("m1.!!!!")]
   [Arguments("m1.AB")]
   [Arguments("m1.AAAAAAAAAAAAAAAAAAAAAAAA")]
   [Arguments("0000")]
   [Arguments("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")]
   public async Task PermissionMask128RejectsMalformedCompactAndHexStrings(string malformed)
   {
      await Assert.That(PermissionMask128.TryParseCompact(malformed.AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask128.TryParse(malformed.AsSpan(), CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   [Arguments("")]
   [Arguments("m1.AQ")]
   [Arguments("m3.AQ")]
   [Arguments("m2.AA")]
   [Arguments("m2.AQ==")]
   [Arguments("m2.!!!!")]
   public async Task PermissionMask256RejectsMalformedCompactStrings(string malformed)
   {
      await Assert.That(PermissionMask256.TryParseCompact(malformed.AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask256.TryParse(malformed.AsSpan(), CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   [Arguments("")]
   [Arguments("m1.AQ")]
   [Arguments("m2.AQ")]
   [Arguments("m3.AA")]
   [Arguments("m3.AQ==")]
   [Arguments("m3.!!!!")]
   public async Task PermissionMask512RejectsMalformedCompactStrings(string malformed)
   {
      await Assert.That(PermissionMask512.TryParseCompact(malformed.AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask512.TryParse(malformed.AsSpan(), CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task PermissionMaskBitwiseAlgebraHoldsAcrossAllThreeWidths()
   {
      var a128 = PermissionMask128.FromBit(1) | PermissionMask128.FromBit(65);
      var b128 = PermissionMask128.FromBit(65) | PermissionMask128.FromBit(127);

      await Assert.That((a128 | b128).Count).IsEqualTo(3);
      await Assert.That(a128 & b128).IsEqualTo(PermissionMask128.FromBit(65));
      await Assert.That(a128.Except(b128)).IsEqualTo(PermissionMask128.FromBit(1));
      await Assert.That(a128 ^ b128).IsEqualTo(PermissionMask128.FromBit(1) | PermissionMask128.FromBit(127));
      await Assert.That(~~a128).IsEqualTo(a128);
      await Assert.That((~PermissionMask128.Empty)).IsEqualTo(PermissionMask128.AllBits);

      var a256 = PermissionMask256.FromBit(1) | PermissionMask256.FromBit(200);
      var b256 = PermissionMask256.FromBit(200) | PermissionMask256.FromBit(255);
      await Assert.That((a256 & b256)).IsEqualTo(PermissionMask256.FromBit(200));
      await Assert.That(a256.Except(b256)).IsEqualTo(PermissionMask256.FromBit(1));
      await Assert.That(~~a256).IsEqualTo(a256);

      var a512 = PermissionMask512.FromBit(0) | PermissionMask512.FromBit(300);
      var b512 = PermissionMask512.FromBit(300) | PermissionMask512.FromBit(511);
      await Assert.That((a512 & b512)).IsEqualTo(PermissionMask512.FromBit(300));
      await Assert.That(a512.Except(b512)).IsEqualTo(PermissionMask512.FromBit(0));
      await Assert.That(~~a512).IsEqualTo(a512);
   }

   [Test]
   [Arguments("org", "acme", "org:acme")]
   [Arguments("project", "apollo-1", "project:apollo-1")]
   [Arguments("team", "core_eng", "team:core_eng")]
   [Arguments("env_1", "prod:eu-west-1", "env_1:prod:eu-west-1")]
   public async Task PermissionScopeForParseFormatAndEqualityRoundTrip(string type, string id, string expectedValue)
   {
      var scope = PermissionScope.For(type, id);
      var parsed = PermissionScope.Parse(expectedValue, CultureInfo.InvariantCulture);

      await Assert.That(scope.IsGlobal).IsFalse();
      await Assert.That(scope.Value).IsEqualTo(expectedValue);
      await Assert.That(scope.ScopeType).IsEqualTo(type);
      await Assert.That(scope.ScopeId).IsEqualTo(id);
      await Assert.That(scope).IsEqualTo(parsed);
      await Assert.That(scope.GetHashCode()).IsEqualTo(parsed.GetHashCode());

      var dest = new char[expectedValue.Length];
      await Assert.That(scope.TryFormat(dest, out var written, default, CultureInfo.InvariantCulture)).IsTrue();
      await Assert.That(new string(dest, 0, written)).IsEqualTo(expectedValue);
      await Assert.That(scope.TryFormat(new char[expectedValue.Length - 1], out _, default, CultureInfo.InvariantCulture)).IsFalse();
   }

   [Test]
   [Arguments("ORG:acme")]
   [Arguments("org:")]
   [Arguments(":acme")]
   [Arguments("no-colon")]
   [Arguments("org:has space")]
   [Arguments("org:has\ttab")]
   [Arguments("org:has\nnewline")]
   [Arguments("bad type:1")]
   [Arguments("bad.type:1")]
   public async Task PermissionScopeTryParseRejectsInvalidCanonicalKeys(string badScope)
   {
      await Assert.That(PermissionScope.TryParse(badScope.AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionScope.TryParse(badScope, CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task PermissionScopeChainDeduplicatesAndAlwaysPrependsGlobal()
   {
      var org = PermissionScope.Organization("acme");
      var team = PermissionScope.Team("eng");
      var proj = PermissionScope.Project("apollo");

      var emptyChain = PermissionScope.Chain();
      await Assert.That(emptyChain.Length).IsEqualTo(1);
      await Assert.That(emptyChain[0].IsGlobal).IsTrue();

      var chain = PermissionScope.Chain(PermissionScope.Global, org, team, org, proj, team);
      await Assert.That(chain.Length).IsEqualTo(4);
      await Assert.That(chain[0]).IsEqualTo(PermissionScope.Global);
      await Assert.That(chain[1]).IsEqualTo(org);
      await Assert.That(chain[2]).IsEqualTo(team);
      await Assert.That(chain[3]).IsEqualTo(proj);
   }

   [Test]
   public async Task GeneratedTypedMasksAcross128And256And512RoundTripJsonCompactAndScopes()
   {
      var m128 = SmallAppPermissionMask.OrdersWrite | SmallAppPermissionMask.SecurityImpersonate;
      var j128 = JsonSerializer.Serialize(m128);
      var d128 = JsonSerializer.Deserialize<SmallAppPermissionMask>(j128);
      await Assert.That(d128).IsEqualTo(m128);

      var m256 = LargeAppPermissionMask.Bit0 | LargeAppPermissionMask.Bit128 | LargeAppPermissionMask.Bit255;
      var j256 = JsonSerializer.Serialize(m256);
      var d256 = JsonSerializer.Deserialize<LargeAppPermissionMask>(j256);
      await Assert.That(d256).IsEqualTo(m256);

      var m512 = Enterprise512PermissionMask.Lane0Start | Enterprise512PermissionMask.Lane4Start | Enterprise512PermissionMask.Lane7Max;
      var j512 = JsonSerializer.Serialize(m512);
      var d512 = JsonSerializer.Deserialize<Enterprise512PermissionMask>(j512);
      await Assert.That(d512).IsEqualTo(m512);
   }

   [Test]
   [Arguments(PermissionCheckMode.All)]
   [Arguments(PermissionCheckMode.Any)]
   [Arguments(PermissionCheckMode.None)]
   public async Task PermissionsContractFastEnumsRoundTripNames(PermissionCheckMode mode)
   {
      await Assert.That(mode.ToFastString()).IsEqualTo(mode.ToString());
   }
}
