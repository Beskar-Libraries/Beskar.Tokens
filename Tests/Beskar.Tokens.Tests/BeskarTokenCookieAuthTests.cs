using Beskar.Tokens.AspNetCore;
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
}
