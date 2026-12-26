using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using Microsoft.AspNetCore.Http;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class RfcHttpCookieBearerAndCidrConformanceTests
{
   [Test]
   public async Task SessionCookieNameEnforcesExhaustiveRfc6265Section411TokenGrammarAcrossAllByteValues()
   {
      const string rfc2616Separators = "()<>@,;:\\\"/[]?={}";
      RequestDelegate noop = static _ => Task.CompletedTask;

      for (var code = 0; code <= 255; code++)
      {
         var ch = (char)code;
         var name = string.Concat("bsk", ch, "sid");
         var expectedValid = code > 0x20
            && code < 0x7F
            && rfc2616Separators.IndexOf(ch, StringComparison.Ordinal) < 0;

         var threw = false;

         try
         {
            _ = new BeskarTokenAuthenticationMiddleware(
               noop,
               new BeskarTokenAuthOptions { SessionCookieName = name });
         }
         catch (ArgumentException)
         {
            threw = true;
         }

         await Assert.That(!threw).IsEqualTo(expectedValid);
      }

      string[] validPrefixCookies = ["__Host-beskar_session", "__Secure-beskar.sid", "__host-sid", "__secure-sid"];

      for (var i = 0; i < validPrefixCookies.Length; i++)
      {
         var mw = new BeskarTokenAuthenticationMiddleware(
            noop,
            new BeskarTokenAuthOptions { SessionCookieName = validPrefixCookies[i] });
         await Assert.That(mw).IsNotNull();
      }

      string[] invalidApiKeyHeaders = ["Authorization", "authorization", "X-Api:Key", "X Api Key", "X-Api\r\nKey", "X-Api\u0080Key"];

      for (var i = 0; i < invalidApiKeyHeaders.Length; i++)
      {
         var threw = false;

         try
         {
            _ = new BeskarTokenAuthenticationMiddleware(
               noop,
               new BeskarTokenAuthOptions { ApiKeyHeaderName = invalidApiKeyHeaders[i] });
         }
         catch (ArgumentException)
         {
            threw = true;
         }

         await Assert.That(threw).IsTrue();
      }
   }

   [Test]
   public async Task BearerHeaderExtractorAndMiddlewareEnforceRfc6750Section21AndSection3Rules()
   {
      (string Header, string ExpectedToken)[] validHeaders =
      [
         ("Bearer abc.def.ghi", "abc.def.ghi"),
         ("bearer abc.def.ghi", "abc.def.ghi"),
         ("BEARER   abc.def.ghi  ", "abc.def.ghi"),
         ("  BeArEr abc.def.ghi", "abc.def.ghi")
      ];

      for (var i = 0; i < validHeaders.Length; i++)
      {
         var ok = TokenHeaderExtractor.TryExtractBearer(validHeaders[i].Header.AsSpan(), out var start, out var len);
         await Assert.That(ok).IsTrue();
         await Assert.That(validHeaders[i].Header.Substring(start, len)).IsEqualTo(validHeaders[i].ExpectedToken);
      }

      string[] invalidHeaders =
      [
         string.Empty,
         "Bearer",
         "Bearer ",
         "Bearer   ",
         "BeArEr\tabc.def.ghi",
         "Basic dXNlcjpwYXNz",
         "Digest username=\"bob\"",
         "DPoP abc.def.ghi",
         "BearerToken abc.def.ghi",
         "Bearer abc def",
         "Bearer abc\tdef",
         "Bearer abc\r\ndef",
         "Bearer abc\u0000def",
         "Bearer abc\u007Fdef",
         "Bearer abc\u00E9def"
      ];

      for (var i = 0; i < invalidHeaders.Length; i++)
      {
         await Assert.That(TokenHeaderExtractor.TryExtractBearer(invalidHeaders[i].AsSpan(), out _, out _)).IsFalse();
      }

      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var key = new byte[32];
      Array.Fill(key, (byte)0x55);
      using var sym = new InMemorySymmetricTokenKeyProvider("k1", key, clock);
      var jwt = new JwtTokenService(symmetricKeyProvider: sym, timeProvider: clock);
      var token = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.HS256, Subject = "alice", Lifetime = TimeSpan.FromMinutes(5) }).Success!;

      var mw = new BeskarTokenAuthenticationMiddleware(
         static _ => Task.CompletedTask,
         jwtService: jwt,
         options: new BeskarTokenAuthOptions
         {
            RejectInvalidCredentialsImmediately = true,
            JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }
         });

      var dupCtx = new DefaultHttpContext();
      dupCtx.Request.Headers.Append("Authorization", $"Bearer {token}");
      dupCtx.Request.Headers.Append("Authorization", $"Bearer {token}");
      dupCtx.Response.Body = new MemoryStream();
      await mw.InvokeAsync(dupCtx);

      await Assert.That(dupCtx.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);
      await Assert.That(dupCtx.Response.Headers.WWWAuthenticate.ToString()).IsEqualTo("Bearer");
      await Assert.That(dupCtx.Response.Headers.CacheControl.ToString()).IsEqualTo("no-store");
      await Assert.That(dupCtx.Response.Headers.XContentTypeOptions.ToString()).IsEqualTo("nosniff");
   }

   [Test]
   public async Task CookieAuthMiddlewareEnforcesFetchMetadataAndRfc6454SameOriginCsrfRules()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var key = new byte[32];
      Array.Fill(key, (byte)0x42);
      using var sym = new InMemorySymmetricTokenKeyProvider("k1", key, clock);
      var jwt = new JwtTokenService(symmetricKeyProvider: sym, timeProvider: clock);
      var token = jwt.Issue(new JwtIssueRequest { Algorithm = JwtAlgorithm.HS256, Subject = "cookie-user", Lifetime = TimeSpan.FromMinutes(10) }).Success!;

      var mw = new BeskarTokenAuthenticationMiddleware(
         static _ => Task.CompletedTask,
         jwtService: jwt,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "__Host-sid",
            EnforceCookieCsrfProtection = true,
            RequireOriginHeadersForCookieWrites = true,
            JwtValidation = new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] }
         });

      string[] safeMethods = ["GET", "HEAD", "OPTIONS", "TRACE"];

      for (var i = 0; i < safeMethods.Length; i++)
      {
         var safeCtx = CreateCookieRequestContext(safeMethods[i], token);
         await mw.InvokeAsync(safeCtx);
         await Assert.That(safeCtx.GetBeskarAuthContext().IsAuthenticated).IsTrue();
      }

      string[] unsafeMethods = ["POST", "PUT", "PATCH", "DELETE"];

      for (var i = 0; i < unsafeMethods.Length; i++)
      {
         var noOriginCtx = CreateCookieRequestContext(unsafeMethods[i], token);
         await mw.InvokeAsync(noOriginCtx);
         await Assert.That(noOriginCtx.Response.StatusCode).IsEqualTo(StatusCodes.Status403Forbidden);

         var sameOriginCtx = CreateCookieRequestContext(unsafeMethods[i], token);
         sameOriginCtx.Request.Headers["Sec-Fetch-Site"] = "same-origin";
         sameOriginCtx.Request.Headers["Origin"] = "https://app.example.com";
         await mw.InvokeAsync(sameOriginCtx);
         await Assert.That(sameOriginCtx.GetBeskarAuthContext().IsAuthenticated).IsTrue();
      }

      string[] rejectedOrigins =
      [
         "http://app.example.com",
         "https://evil.example.com",
         "https://app.example.com:8443",
         "https://user@app.example.com",
         "https://app.example.com/path",
         "https://app.example.com/?q=1",
         "null"
      ];

      for (var i = 0; i < rejectedOrigins.Length; i++)
      {
         var badOriginCtx = CreateCookieRequestContext("POST", token);
         badOriginCtx.Request.Headers["Origin"] = rejectedOrigins[i];
         await mw.InvokeAsync(badOriginCtx);
         await Assert.That(badOriginCtx.Response.StatusCode).IsEqualTo(StatusCodes.Status403Forbidden);
      }

      var upgradeCtx = CreateCookieRequestContext("GET", token);
      upgradeCtx.Request.Headers["Upgrade"] = "websocket";
      await mw.InvokeAsync(upgradeCtx);
      await Assert.That(upgradeCtx.Response.StatusCode).IsEqualTo(StatusCodes.Status403Forbidden);
   }

   [Test]
   public async Task CidrMatcherConformsToRfc4632Ipv4BoundaryBitmasksAndStrictDottedQuadGrammar()
   {
      (string Rule, string InRange, string OutOfRange)[] ipv4Vectors =
      [
         ("0.0.0.0/0", "203.0.113.42", string.Empty),
         ("128.0.0.0/1", "255.255.255.255", "127.255.255.255"),
         ("10.0.0.0/7", "11.255.255.255", "12.0.0.0"),
         ("10.0.0.0/8", "10.255.255.255", "11.0.0.0"),
         ("10.128.0.0/9", "10.255.255.255", "10.127.255.255"),
         ("172.16.0.0/15", "172.17.255.255", "172.18.0.0"),
         ("192.168.0.0/16", "192.168.255.255", "192.169.0.0"),
         ("198.51.100.0/23", "198.51.101.255", "198.51.102.0"),
         ("192.0.2.0/24", "192.0.2.255", "192.0.3.0"),
         ("192.0.2.128/25", "192.0.2.255", "192.0.2.127"),
         ("192.0.2.0/31", "192.0.2.1", "192.0.2.2"),
         ("203.0.113.7/32", "203.0.113.7", "203.0.113.8"),
         ("203.0.113.7", "203.0.113.7", "203.0.113.6")
      ];

      for (var i = 0; i < ipv4Vectors.Length; i++)
      {
         var v = ipv4Vectors[i];
         await Assert.That(CidrMatcher.IsValidRule(v.Rule.AsSpan())).IsTrue();
         await Assert.That(CidrMatcher.MatchesAny(v.InRange.AsSpan(), [v.Rule])).IsTrue();

         if (!string.IsNullOrEmpty(v.OutOfRange))
         {
            await Assert.That(CidrMatcher.MatchesAny(v.OutOfRange.AsSpan(), [v.Rule])).IsFalse();
         }
      }

      string[] invalidIpv4Rules =
      [
         string.Empty,
         "010.0.0.1/24",
         "192.168.001.0/24",
         "10.1/16",
         "127.1",
         "256.0.0.1/24",
         "192.0.2.1/33",
         "192.0.2.1/-1",
         "192.0.2.1/+24",
         "192.0.2.1/",
         "192.0.2.1/24/24"
      ];

      for (var i = 0; i < invalidIpv4Rules.Length; i++)
      {
         await Assert.That(CidrMatcher.IsValidRule(invalidIpv4Rules[i].AsSpan())).IsFalse();
      }

      await Assert.That(CidrMatcher.MatchesAny("010.0.0.1".AsSpan(), ["10.0.0.0/8"])).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("10.1".AsSpan(), ["10.0.0.0/8"])).IsFalse();
   }

   [Test]
   public async Task CidrMatcherConformsToRfc4291Ipv6BitmasksCompressionAndSection2552Ipv4MappedAddresses()
   {
      (string Rule, string InRange, string OutOfRange)[] ipv6Vectors =
      [
         ("::/0", "2001:db8::1", string.Empty),
         ("8000::/1", "ffff::1", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
         ("2001:db8::/32", "2001:DB8:FFFF::1", "2001:db9::1"),
         ("2001:db8:abcd::/48", "2001:db8:abcd:ffff::1", "2001:db8:abce::1"),
         ("2001:db8:0:1::/64", "2001:db8:0:1:ffff:ffff:ffff:ffff", "2001:db8:0:2::1"),
         ("2001:db8::/96", "2001:db8::ffff:ffff", "2001:db8::1:0:0"),
         ("2001:db8::2/127", "2001:db8::3", "2001:db8::4"),
         ("2001:db8::1/128", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::2"),
         ("::1", "0:0:0:0:0:0:0:1", "::2")
      ];

      for (var i = 0; i < ipv6Vectors.Length; i++)
      {
         var v = ipv6Vectors[i];
         await Assert.That(CidrMatcher.IsValidRule(v.Rule.AsSpan())).IsTrue();
         await Assert.That(CidrMatcher.MatchesAny(v.InRange.AsSpan(), [v.Rule])).IsTrue();

         if (!string.IsNullOrEmpty(v.OutOfRange))
         {
            await Assert.That(CidrMatcher.MatchesAny(v.OutOfRange.AsSpan(), [v.Rule])).IsFalse();
         }
      }

      await Assert.That(CidrMatcher.MatchesAny("::ffff:192.0.2.44".AsSpan(), ["192.0.2.0/24"])).IsTrue();
      await Assert.That(CidrMatcher.MatchesAny("192.0.2.44".AsSpan(), ["::ffff:192.0.2.0/120"])).IsTrue();
      await Assert.That(CidrMatcher.MatchesAny("::ffff:192.0.2.44".AsSpan(), ["::ffff:192.0.2.0/120"])).IsTrue();
      await Assert.That(CidrMatcher.MatchesAny("::ffff:192.0.3.44".AsSpan(), ["::ffff:192.0.2.0/120"])).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("192.0.2.44".AsSpan(), ["::ffff:0:0/96"])).IsTrue();

      await Assert.That(CidrMatcher.IsValidRule("::ffff:192.0.2.0/95".AsSpan())).IsFalse();
      await Assert.That(CidrMatcher.IsValidRule("::ffff:192.0.2.0/129".AsSpan())).IsFalse();
      await Assert.That(CidrMatcher.IsValidRule("2001:db8::/129".AsSpan())).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("192.0.2.1".AsSpan(), ["::/0"])).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("2001:db8::1".AsSpan(), ["0.0.0.0/0"])).IsFalse();

      string[] malformedIpv6AndPrefixRules =
      [
         "::1%eth0/128",
         "::1%foo\r\nbar/128",
         "[::1]:99999/128",
         "[::ffff:192.0.2.0]:443/120",
         "::ffff:192.0.2.0%1/120",
         "2001:db8::1%/128",
         "::ffff:010.0.0.0/104",
         "10.0.0.0/08",
         "10.0.0.0/00",
         "2001:db8::/032"
      ];

      for (var i = 0; i < malformedIpv6AndPrefixRules.Length; i++)
      {
         await Assert.That(CidrMatcher.IsValidRule(malformedIpv6AndPrefixRules[i].AsSpan())).IsFalse();
      }

      await Assert.That(CidrMatcher.MatchesAny("[::ffff:192.0.2.42]:9999".AsSpan(), ["192.0.2.0/24"])).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("::ffff:192.0.2.42%evil\r\nheader".AsSpan(), ["192.0.2.0/24"])).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("[2001:db8::1]:443".AsSpan(), ["2001:db8::/32"])).IsFalse();
      await Assert.That(CidrMatcher.MatchesAny("2001:db8::1%eth0".AsSpan(), ["2001:db8::/32"])).IsFalse();
   }

   private static DefaultHttpContext CreateCookieRequestContext(string method, string token)
   {
      var ctx = new DefaultHttpContext();
      ctx.Request.Method = method;
      ctx.Request.Scheme = "https";
      ctx.Request.Host = new HostString("app.example.com");
      ctx.Request.Headers.Cookie = $"__Host-sid={token}";
      ctx.Response.Body = new MemoryStream();
      return ctx;
   }
}
