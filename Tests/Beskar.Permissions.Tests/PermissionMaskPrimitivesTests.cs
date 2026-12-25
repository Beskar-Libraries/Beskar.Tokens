using System.Globalization;
using System.Text.Json;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Permissions.Tests;

public sealed class PermissionMaskPrimitivesTests
{
   [Test]
   public async Task Flags128MaskSupportsAllBitwiseOperationsWildcardsImplicationsAndRoundTrips()
   {
      var direct = SmallAppPermissionMask.OrdersDelete;
      var expanded = direct.ExpandImplications();

      await Assert.That(expanded.Has(SmallAppPermission.OrdersRead)).IsTrue();
      await Assert.That(expanded.Has(SmallAppPermission.OrdersWrite)).IsTrue();
      await Assert.That(expanded.Has(SmallAppPermission.OrdersDelete)).IsTrue();
      await Assert.That(expanded.Count).IsEqualTo(3);

      var admin = SmallAppPermissionMask.RoleAdmin;
      await Assert.That(admin.Has(SmallAppPermission.SecurityImpersonate)).IsFalse();
      await Assert.That(admin.Has(SmallAppPermission.OrdersDelete)).IsTrue();
      await Assert.That(admin.Has(SmallAppPermission.WebhooksManage)).IsTrue();

      var flags128 = admin.ToFlags128();
      var fromFlags = SmallAppPermissionMask.FromFlags128(flags128);
      await Assert.That(fromFlags).IsEqualTo(admin);

      var compact = admin.ToCompactString();
      await Assert.That(SmallAppPermissionMask.TryParseCompact(compact.AsSpan(), out var parsedCompact)).IsTrue();
      await Assert.That(parsedCompact).IsEqualTo(admin);

      var hex = admin.ToString("x", CultureInfo.InvariantCulture);
      await Assert.That(SmallAppPermissionMask.TryParse(hex.AsSpan(), CultureInfo.InvariantCulture, out var parsedHex)).IsTrue();
      await Assert.That(parsedHex).IsEqualTo(admin);

      await Assert.That(SmallAppPermissionMask.TryParseScopes("orders:* billing:read".AsSpan(), out var parsedScopes)).IsTrue();
      await Assert.That(parsedScopes.HasAll(SmallAppPermissionMask.WildcardOrders | SmallAppPermission.BillingRead)).IsTrue();
      await Assert.That(SmallAppPermissionMask.TryParseScopes("orders:read unknown:scope".AsSpan(), out _)).IsFalse();
      await Assert.That(SmallAppPermissionMask.TryParseScopes("orders:read unknown:scope".AsSpan(), out var ignoredUnknown, ignoreUnknown: true)).IsTrue();
      await Assert.That(ignoredUnknown).IsEqualTo(SmallAppPermissionMask.OrdersRead);

      var json = JsonSerializer.Serialize(admin);
      var fromJson = JsonSerializer.Deserialize<SmallAppPermissionMask>(json);
      await Assert.That(fromJson).IsEqualTo(admin);

      var fromScopeArray = JsonSerializer.Deserialize<SmallAppPermissionMask>("[\"orders:*\",\"webhooks:manage\"]");
      await Assert.That(fromScopeArray).IsEqualTo(SmallAppPermissionMask.WildcardOrders | SmallAppPermission.WebhooksManage);
   }

   [Test]
   public async Task Flags256MaskHandlesAllFour64BitLaneBoundariesAndCompactSerialization()
   {
      var mask = LargeAppPermissionMask.From(
         LargeAppPermission.Bit0,
         LargeAppPermission.Bit63,
         LargeAppPermission.Bit64,
         LargeAppPermission.Bit127,
         LargeAppPermission.Bit128,
         LargeAppPermission.Bit191,
         LargeAppPermission.Bit192,
         LargeAppPermission.Bit255);

      await Assert.That(mask.Count).IsEqualTo(8);
      await Assert.That(mask).IsEqualTo(LargeAppPermissionMask.All);
      await Assert.That(mask.Has(LargeAppPermission.Bit255)).IsTrue();
      await Assert.That(LargeAppPermissionMask.Bit255.ExpandImplications().HasAll(LargeAppPermissionMask.Bit0 | LargeAppPermission.Bit128 | LargeAppPermission.Bit255)).IsTrue();

      var flags256 = mask.ToFlags256();
      await Assert.That(flags256.CountSetBits()).IsEqualTo(8);
      await Assert.That(LargeAppPermissionMask.FromFlags256(flags256)).IsEqualTo(mask);

      var compact = mask.ToCompactString();
      await Assert.That(compact.StartsWith("m2.", StringComparison.Ordinal)).IsTrue();
      await Assert.That(LargeAppPermissionMask.TryParseCompact(compact.AsSpan(), out var roundTripped)).IsTrue();
      await Assert.That(roundTripped).IsEqualTo(mask);

      var raw = mask.ToUnderlyingMask();
      var bytes = new byte[32];
      await Assert.That(raw.TryWriteBytes(bytes)).IsTrue();
      await Assert.That(PermissionMask256.TryReadBytes(bytes, out var fromBytes)).IsTrue();
      await Assert.That(fromBytes).IsEqualTo(raw);

      await Assert.That(PermissionMask256.TryParseCompact("m2.INVALID===" .AsSpan(), out _)).IsFalse();
      await Assert.That(PermissionMask128.TryParseCompact("m1.AB".AsSpan(), out _)).IsFalse();
   }

   [Test]
   public async Task PermissionScopeSupportsSpanParsingFormattingAndDeduplicatedChain()
   {
      var parsedFromString = PermissionScope.Parse("project:apollo", CultureInfo.InvariantCulture);
      await Assert.That(parsedFromString.ScopeType).IsEqualTo("project");
      await Assert.That(parsedFromString.ScopeId).IsEqualTo("apollo");
      await Assert.That(parsedFromString.IsGlobal).IsFalse();

      var parsedFromSpanOk = PermissionScope.TryParse("org:acme".AsSpan(), CultureInfo.InvariantCulture, out var parsedFromSpan);
      await Assert.That(parsedFromSpanOk).IsTrue();
      await Assert.That(parsedFromSpan).IsEqualTo(PermissionScope.Organization("acme"));

      var emptySpanOk = PermissionScope.TryParse(ReadOnlySpan<char>.Empty, CultureInfo.InvariantCulture, out var emptyScope);
      await Assert.That(emptySpanOk).IsTrue();
      await Assert.That(emptyScope.IsGlobal).IsTrue();

      var invalidSpanOk = PermissionScope.TryParse("BAD_UPPER:1".AsSpan(), CultureInfo.InvariantCulture, out _);
      await Assert.That(invalidSpanOk).IsFalse();

      var dest = new char[32];
      var formattedOk = parsedFromString.TryFormat(dest, out var written, default, CultureInfo.InvariantCulture);
      var formattedText = new string(dest, 0, written);
      await Assert.That(formattedOk).IsTrue();
      await Assert.That(formattedText).IsEqualTo("project:apollo");
      await Assert.That(parsedFromString.ToString(null, CultureInfo.InvariantCulture)).IsEqualTo("project:apollo");

      var tooSmall = new char[4];
      var smallOk = parsedFromString.TryFormat(tooSmall, out var zeroWritten, default, CultureInfo.InvariantCulture);
      await Assert.That(smallOk).IsFalse();
      await Assert.That(zeroWritten).IsEqualTo(0);

      var org = PermissionScope.Organization("acme");
      var proj = PermissionScope.Project("apollo");
      var chain = PermissionScope.Chain(PermissionScope.Global, org, proj, org, PermissionScope.Global, proj);
      await Assert.That(chain.Length).IsEqualTo(3);
      await Assert.That(chain[0]).IsEqualTo(PermissionScope.Global);
      await Assert.That(chain[1]).IsEqualTo(org);
      await Assert.That(chain[2]).IsEqualTo(proj);
   }
}
