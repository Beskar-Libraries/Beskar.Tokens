using Beskar.Tokens.AspNetCore;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Stores;
using Microsoft.AspNetCore.Http;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class BeskarTokenCookieAuthTests
{
   [Test]
   public async Task MiddlewareRejectsMalformedSessionCookieNames()
   {
      RequestDelegate next = static _ => Task.CompletedTask;
      string[] badNames = ["", "   ", "bad;cookie", "bad=cookie", "bad cookie", "bad/cookie", "bad(cookie)", "bad\rcookie"];

      for (var i = 0; i < badNames.Length; i++)
      {
         var threw = false;

         try
         {
            _ = new BeskarTokenAuthenticationMiddleware(next, options: new BeskarTokenAuthOptions
            {
               SessionCookieName = badNames[i]
            });
         }
         catch (ArgumentException)
         {
            threw = true;
         }

         await Assert.That(threw).IsTrue();
      }

      var valid = new BeskarTokenAuthenticationMiddleware(next, options: new BeskarTokenAuthOptions
      {
         SessionCookieName = "__Host-beskar_session"
      });

      await Assert.That(valid).IsNotNull();
   }

   [Test]
   public async Task MiddlewareRejectsSessionCookieValuesContainingControlCharacters()
   {
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "ck");
      var jwt = new JwtTokenService(sym);
      var nextCalled = false;

      var middleware = new BeskarTokenAuthenticationMiddleware(
         _ =>
         {
            nextCalled = true;
            return Task.CompletedTask;
         },
         jwt,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "beskar_sess",
            RejectInvalidCredentialsImmediately = true
         });

      var ctx = new DefaultHttpContext();
      ctx.Request.Method = HttpMethods.Get;
      ctx.Response.Body = new MemoryStream();
      ctx.Request.Headers.Cookie = "beskar_sess=abc%01def";

      await middleware.InvokeAsync(ctx);

      await Assert.That(nextCalled).IsFalse();
      await Assert.That(ctx.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);
   }

   [Test]
   public async Task MiddlewareRejectsDuplicateCaseCollidingAndBlankSessionCookies()
   {
      using var sym = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "cookie-dup");
      var jwt = new JwtTokenService(sym);
      var victimToken = jwt.Issue(new JwtIssueRequest { Subject = "user:victim" }).Success!;
      var attackerToken = jwt.Issue(new JwtIssueRequest { Subject = "user:attacker" }).Success!;

      string[] maliciousHeaders =
      [
         $"__Host-session={victimToken}; __HOST-SESSION={attackerToken}",
         $"__host-session={attackerToken}",
         $"__Host-session={victimToken}; __Host-session={attackerToken}",
         "__Host-session=   "
      ];

      for (var i = 0; i < maliciousHeaders.Length; i++)
      {
         var nextCalled = false;
         var middleware = new BeskarTokenAuthenticationMiddleware(
            _ =>
            {
               nextCalled = true;
               return Task.CompletedTask;
            },
            jwt,
            options: new BeskarTokenAuthOptions
            {
               SessionCookieName = "__Host-session",
               RejectInvalidCredentialsImmediately = true
            });

         var ctx = new DefaultHttpContext();
         ctx.Request.Method = HttpMethods.Get;
         ctx.Response.Body = new MemoryStream();
         ctx.Request.Headers.Cookie = maliciousHeaders[i];

         await middleware.InvokeAsync(ctx);

         await Assert.That(nextCalled).IsFalse();
         await Assert.That(ctx.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);
         await Assert.That(ctx.GetBeskarAuthContext().IsAuthenticated).IsFalse();
      }

      var validCtx = new DefaultHttpContext();
      validCtx.Request.Method = HttpMethods.Get;
      validCtx.Response.Body = new MemoryStream();
      validCtx.Request.Headers.Cookie = $"theme=dark; __Host-session={victimToken}";

      var validNextCalled = false;
      var validMiddleware = new BeskarTokenAuthenticationMiddleware(
         _ =>
         {
            validNextCalled = true;
            return Task.CompletedTask;
         },
         jwt,
         options: new BeskarTokenAuthOptions
         {
            SessionCookieName = "__Host-session",
            RejectInvalidCredentialsImmediately = true
         });

      await validMiddleware.InvokeAsync(validCtx);

      await Assert.That(validNextCalled).IsTrue();
      await Assert.That(validCtx.GetBeskarAuthContext().IsAuthenticated).IsTrue();
      await Assert.That(validCtx.GetBeskarAuthContext().SubjectId).IsEqualTo("user:victim");
   }

   [Test]
   public async Task MiddlewareRejectsCookieAndInvalidHttpDelimiterApiKeyHeaderNames()
   {
      RequestDelegate next = static _ => Task.CompletedTask;
      string[] invalidHeaderNames = ["Cookie", "cookie", "X-Api(Key)", "X-Api/Key", "X-Api;Key", "X-Api=Key"];

      for (var i = 0; i < invalidHeaderNames.Length; i++)
      {
         var name = invalidHeaderNames[i];
         await Assert.That(() => new BeskarTokenAuthenticationMiddleware(next, options: new BeskarTokenAuthOptions
         {
            ApiKeyHeaderName = name
         })).Throws<ArgumentException>();
      }
   }
}
