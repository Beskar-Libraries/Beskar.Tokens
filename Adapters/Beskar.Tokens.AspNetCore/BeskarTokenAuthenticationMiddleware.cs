using System.Runtime.CompilerServices;
using System.Text;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.AspNetCore;

/// <summary>
/// Zero-reflection ASP.NET Core middleware authenticating Bearer JWT, Bearer PASETO, <c>X-Api-Key</c>,
/// and optional CSRF-protected <c>HttpOnly</c> session cookie requests into <see cref="BeskarAuthContext"/>.
/// </summary>
public sealed class BeskarTokenAuthenticationMiddleware
{
   private readonly RequestDelegate _next;
   private readonly IJwtTokenService? _jwtService;
   private readonly IPasetoTokenService? _pasetoService;
   private readonly IApiKeyService? _apiKeyService;
   private readonly BeskarTokenAuthOptions _options;

   /// <summary>Initializes a new <see cref="BeskarTokenAuthenticationMiddleware"/> resolving optional token services per request from DI.</summary>
   [ActivatorUtilitiesConstructor]
   [OverloadResolutionPriority(1)]
   public BeskarTokenAuthenticationMiddleware(
      RequestDelegate next,
      BeskarTokenAuthOptions? options = null)
      : this(next, jwtService: null, pasetoService: null, apiKeyService: null, options: options)
   {
   }

   /// <summary>Initializes a new <see cref="BeskarTokenAuthenticationMiddleware"/> with explicit service instances.</summary>
   public BeskarTokenAuthenticationMiddleware(
      RequestDelegate next,
      IJwtTokenService? jwtService = null,
      IPasetoTokenService? pasetoService = null,
      IApiKeyService? apiKeyService = null,
      BeskarTokenAuthOptions? options = null)
   {
      ArgumentNullException.ThrowIfNull(next);
      _next = next;
      _jwtService = jwtService;
      _pasetoService = pasetoService;
      _apiKeyService = apiKeyService;
      _options = options ?? new BeskarTokenAuthOptions();
      ValidateApiKeyHeaderName(_options.ApiKeyHeaderName);

      if (_options.SessionCookieName is not null)
      {
         ValidateSessionCookieName(_options.SessionCookieName);
      }
   }

   /// <summary>Processes an incoming HTTP request and authenticates any supplied credential headers.</summary>
   public async Task InvokeAsync(HttpContext context)
   {
      context.Items[BeskarAuthContext.HttpContextItemKey] = BeskarAuthContext.Anonymous;

      var jwtService = _jwtService ?? context.RequestServices?.GetService<IJwtTokenService>();
      var pasetoService = _pasetoService ?? context.RequestServices?.GetService<IPasetoTokenService>();
      var apiKeyService = _apiKeyService ?? context.RequestServices?.GetService<IApiKeyService>();

      var hasApiKeyHeader = context.Request.Headers.TryGetValue(_options.ApiKeyHeaderName, out var apiKeyValues)
         && apiKeyValues.Count > 0;
      var hasAuthHeader = context.Request.Headers.TryGetValue("Authorization", out var authValues)
         && authValues.Count > 0;

      if (hasApiKeyHeader && hasAuthHeader)
      {
         if (_options.RejectInvalidCredentialsImmediately)
         {
            await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
            return;
         }

         await _next(context).ConfigureAwait(false);
         return;
      }

      if (hasApiKeyHeader)
      {
         if (apiKeyValues.Count > 1)
         {
            if (_options.RejectInvalidCredentialsImmediately)
            {
               await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
               return;
            }
         }
         else
         {
            var rawHeader = apiKeyValues[0] ?? string.Empty;

            if (!TokenHeaderExtractor.TryExtractApiKey(rawHeader.AsSpan(), out var start, out var length))
            {
               if (_options.RejectInvalidCredentialsImmediately)
               {
                  await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
                  return;
               }
            }
            else if (apiKeyService is null)
            {
               if (_options.RejectInvalidCredentialsImmediately)
               {
                  await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
                  return;
               }
            }
            else
            {
               var req = BuildApiKeyValidationRequest(context);
               var res = await apiKeyService.ValidateAsync(rawHeader.AsMemory(start, length), req, context.RequestAborted).ConfigureAwait(false);

               if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Record.OwnerId))
               {
                  if (_options.RejectInvalidCredentialsImmediately)
                  {
                     var errCode = res.Failed ? res.Error.Code : TokenErrorCode.InvalidPayload;
                     await WriteUnauthorizedAsync(context, errCode).ConfigureAwait(false);
                     return;
                  }
               }
               else
               {
                  var rec = res.Success.Record;
                  context.Items[BeskarAuthContext.HttpContextItemKey] = new BeskarAuthContext
                  {
                     IsAuthenticated = true,
                     SubjectId = rec.OwnerId,
                     TenantId = rec.TenantId,
                     TokenId = rec.PublicId,
                     Format = TokenFormat.ApiKey,
                     Scopes = rec.Scopes,
                     Roles = [],
                     PermissionMaskRaw = rec.PermissionMask,
                     ExpiresAtUtc = rec.ExpiresAtUtc
                  };

                  await _next(context).ConfigureAwait(false);
                  return;
               }
            }
         }
      }

      if (hasAuthHeader)
      {
         if (authValues.Count > 1)
         {
            if (_options.RejectInvalidCredentialsImmediately)
            {
               await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
               return;
            }
         }
         else
         {
            var rawAuth = authValues[0] ?? string.Empty;

            if (!TokenHeaderExtractor.TryExtractBearer(rawAuth.AsSpan(), out var start, out var length))
            {
               if (_options.RejectInvalidCredentialsImmediately)
               {
                  await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
                  return;
               }
            }
            else
            {
               var authOutcome = await AuthenticateBearerAsync(
                  rawAuth.AsMemory(start, length),
                  context,
                  jwtService,
                  pasetoService,
                  apiKeyService,
                  allowApiKeys: true).ConfigureAwait(false);

               if (authOutcome is not null)
               {
                  context.Items[BeskarAuthContext.HttpContextItemKey] = authOutcome;
               }
               else if (_options.RejectInvalidCredentialsImmediately)
               {
                  return;
               }
            }
         }
      }
      else if (!hasApiKeyHeader
         && !string.IsNullOrEmpty(_options.SessionCookieName)
         && TryExtractSessionCookie(context, _options.SessionCookieName, out var cookieToken, out var isInvalidCookie))
      {
         if (_options.EnforceCookieCsrfProtection
            && RequiresCookieCsrfValidation(context)
            && !IsValidSameOriginRequest(context, _options.RequireOriginHeadersForCookieWrites))
         {
            await WriteCsrfForbiddenAsync(context).ConfigureAwait(false);
            return;
         }

         if (isInvalidCookie
            || string.IsNullOrWhiteSpace(cookieToken)
            || !TokenHeaderExtractor.TryExtractApiKey(cookieToken.AsSpan(), out var cookieStart, out var cookieLen))
         {
            if (_options.RejectInvalidCredentialsImmediately)
            {
               await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
               return;
            }
         }
         else
         {
            var authOutcome = await AuthenticateBearerAsync(
               cookieToken.AsMemory(cookieStart, cookieLen),
               context,
               jwtService,
               pasetoService,
               apiKeyService,
               allowApiKeys: false).ConfigureAwait(false);

            if (authOutcome is not null)
            {
               context.Items[BeskarAuthContext.HttpContextItemKey] = authOutcome;
            }
            else if (_options.RejectInvalidCredentialsImmediately)
            {
               return;
            }
         }
      }

      await _next(context).ConfigureAwait(false);
   }

   private async ValueTask<BeskarAuthContext?> AuthenticateBearerAsync(
      ReadOnlyMemory<char> bearerMemory,
      HttpContext context,
      IJwtTokenService? jwtService,
      IPasetoTokenService? pasetoService,
      IApiKeyService? apiKeyService,
      bool allowApiKeys)
   {
      var bearer = bearerMemory.Span;

      if (pasetoService is not null
         && (bearer.StartsWith("v4.", StringComparison.Ordinal) || bearer.StartsWith("v3.", StringComparison.Ordinal)))
      {
         var res = pasetoService.Validate(bearer, _options.PasetoValidation);

         if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Subject))
         {
            if (_options.RejectInvalidCredentialsImmediately)
            {
               var errCode = res.Failed ? res.Error.Code : TokenErrorCode.InvalidPayload;
               await WriteUnauthorizedAsync(context, errCode).ConfigureAwait(false);
            }

            return null;
         }

         var v = res.Success;
         var hasMfaAmr = HasMfaAuthMethod(v.AuthMethods);

         return new BeskarAuthContext
         {
            IsAuthenticated = true,
            SubjectId = v.Subject,
            TenantId = v.TenantId,
            TokenId = string.IsNullOrWhiteSpace(v.TokenId) ? null : v.TokenId,
            Format = v.Version == PasetoVersion.V3
               ? (v.Purpose == PasetoPurpose.Local ? TokenFormat.PasetoV3Local : TokenFormat.PasetoV3Public)
               : (v.Purpose == PasetoPurpose.Local ? TokenFormat.PasetoV4Local : TokenFormat.PasetoV4Public),
            Scopes = v.Scopes,
            Roles = v.Roles,
            PermissionMaskRaw = v.PermissionMask,
            MfaVerifiedAtUtc = hasMfaAmr
               ? (v.AuthTimeUtc ?? (_options.AllowIssuedAtFallbackForMfaTime ? v.IssuedAtUtc : null))
               : null,
            ExpiresAtUtc = v.ExpiresAtUtc
         };
      }

      if (jwtService is not null
         && !bearer.StartsWith("v4.", StringComparison.Ordinal)
         && !bearer.StartsWith("v3.", StringComparison.Ordinal)
         && HasTwoDots(bearer))
      {
         var res = jwtService.Validate(bearer, _options.JwtValidation);

         if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Subject))
         {
            if (_options.RejectInvalidCredentialsImmediately)
            {
               var errCode = res.Failed ? res.Error.Code : TokenErrorCode.InvalidPayload;
               await WriteUnauthorizedAsync(context, errCode).ConfigureAwait(false);
            }

            return null;
         }

         var v = res.Success;
         var hasMfaAmr = HasMfaAuthMethod(v.AuthMethods);

         return new BeskarAuthContext
         {
            IsAuthenticated = true,
            SubjectId = v.Subject,
            TenantId = v.TenantId,
            TokenId = string.IsNullOrWhiteSpace(v.TokenId) ? null : v.TokenId,
            Format = TokenFormat.Jwt,
            Scopes = v.Scopes,
            Roles = v.Roles,
            PermissionMaskRaw = v.PermissionMask,
            MfaVerifiedAtUtc = hasMfaAmr
               ? (v.AuthTimeUtc ?? (_options.AllowIssuedAtFallbackForMfaTime ? v.IssuedAtUtc : null))
               : null,
            ExpiresAtUtc = v.ExpiresAtUtc
         };
      }

      if (allowApiKeys
         && apiKeyService is not null
         && !bearer.StartsWith("v4.", StringComparison.Ordinal)
         && !bearer.StartsWith("v3.", StringComparison.Ordinal)
         && !HasTwoDots(bearer)
         && HasApiKeyShape(bearer))
      {
         var req = BuildApiKeyValidationRequest(context);
         var res = await apiKeyService.ValidateAsync(bearerMemory, req, context.RequestAborted).ConfigureAwait(false);

         if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Record.OwnerId))
         {
            if (_options.RejectInvalidCredentialsImmediately)
            {
               var errCode = res.Failed ? res.Error.Code : TokenErrorCode.InvalidPayload;
               await WriteUnauthorizedAsync(context, errCode).ConfigureAwait(false);
            }

            return null;
         }

         var rec = res.Success.Record;
         return new BeskarAuthContext
         {
            IsAuthenticated = true,
            SubjectId = rec.OwnerId,
            TenantId = rec.TenantId,
            TokenId = rec.PublicId,
            Format = TokenFormat.ApiKey,
            Scopes = rec.Scopes,
            Roles = [],
            PermissionMaskRaw = rec.PermissionMask,
            ExpiresAtUtc = rec.ExpiresAtUtc
         };
      }

      if (_options.RejectInvalidCredentialsImmediately)
      {
         await WriteUnauthorizedAsync(context, TokenErrorCode.MalformedToken).ConfigureAwait(false);
      }

      return null;
   }

   private ApiKeyValidationRequest BuildApiKeyValidationRequest(HttpContext context)
      => new()
      {
         ExpectedPrefix = _options.ApiKeyValidation?.ExpectedPrefix,
         ExpectedEnvironment = _options.ApiKeyValidation?.ExpectedEnvironment,
         ExpectedCustomEnvironmentLabel = _options.ApiKeyValidation?.ExpectedCustomEnvironmentLabel,
         RequiredScopes = _options.ApiKeyValidation?.RequiredScopes ?? [],
         UpdateLastUsed = _options.ApiKeyValidation?.UpdateLastUsed ?? true,
         RemoteIpAddress = context.Connection.RemoteIpAddress?.ToString(),
         Origin = ExtractSingleOriginHeader(context)
      };

   private static bool HasApiKeyShape(ReadOnlySpan<char> span)
   {
      var first = span.IndexOf('_');

      if (first <= 0 || first + 2 >= span.Length)
      {
         return false;
      }

      var second = span[(first + 1)..].IndexOf('_');
      return second > 0 && first + 1 + second + 1 < span.Length;
   }

   private static bool HasMfaAuthMethod(string[] authMethods)
   {
      for (var i = 0; i < authMethods.Length; i++)
      {
         if (string.Equals(authMethods[i], "mfa", StringComparison.OrdinalIgnoreCase)
            || string.Equals(authMethods[i], "otp", StringComparison.OrdinalIgnoreCase))
         {
            return true;
         }
      }

      return false;
   }

   private static bool HasTwoDots(ReadOnlySpan<char> span)
   {
      var first = span.IndexOf('.');

      if (first <= 0)
      {
         return false;
      }

      var second = span[(first + 1)..].IndexOf('.');
      return second > 0 && span[(first + 1 + second + 1)..].IndexOf('.') < 0;
   }

   private static string? ExtractSingleOriginHeader(HttpContext context)
   {
      var origins = context.Request.Headers.Origin;
      return origins.Count == 1 ? origins[0] : null;
   }

   private static bool TryExtractSessionCookie(
      HttpContext context,
      string sessionCookieName,
      out string? cookieToken,
      out bool isInvalidCookie)
   {
      cookieToken = null;
      isInvalidCookie = false;

      var cookieHeaders = context.Request.Headers.Cookie;

      if (cookieHeaders.Count == 0)
      {
         return false;
      }

      var targetName = sessionCookieName.AsSpan();
      var exactMatches = 0;
      var caseCollidingMatches = 0;
      string? matchedValue = null;

      for (var i = 0; i < cookieHeaders.Count; i++)
      {
         var header = cookieHeaders[i];

         if (string.IsNullOrEmpty(header))
         {
            continue;
         }

         var remaining = header.AsSpan();

         while (!remaining.IsEmpty)
         {
            var sepIdx = remaining.IndexOf(';');
            ReadOnlySpan<char> pair;

            if (sepIdx >= 0)
            {
               pair = remaining[..sepIdx];
               remaining = remaining[(sepIdx + 1)..];
            }
            else
            {
               pair = remaining;
               remaining = default;
            }

            pair = TrimCookieWhitespace(pair);

            if (pair.IsEmpty)
            {
               continue;
            }

            var eqIdx = pair.IndexOf('=');

            if (eqIdx <= 0)
            {
               continue;
            }

            var name = TrimCookieWhitespace(pair[..eqIdx]);

            if (!name.Equals(targetName, StringComparison.OrdinalIgnoreCase))
            {
               continue;
            }

            if (name.Equals(targetName, StringComparison.Ordinal))
            {
               exactMatches++;

               if (exactMatches == 1)
               {
                  matchedValue = new string(TrimCookieWhitespace(pair[(eqIdx + 1)..]));
               }
            }
            else
            {
               caseCollidingMatches++;
            }
         }
      }

      if (exactMatches == 0 && caseCollidingMatches == 0)
      {
         return false;
      }

      if (exactMatches != 1 || caseCollidingMatches > 0 || string.IsNullOrWhiteSpace(matchedValue))
      {
         isInvalidCookie = true;
         return true;
      }

      cookieToken = matchedValue;
      return true;
   }

   private static ReadOnlySpan<char> TrimCookieWhitespace(ReadOnlySpan<char> span)
   {
      var left = 0;
      var right = span.Length;

      while (left < right && (span[left] == ' ' || span[left] == '\t'))
      {
         left++;
      }

      while (right > left && (span[right - 1] == ' ' || span[right - 1] == '\t'))
      {
         right--;
      }

      return span[left..right];
   }

   private static void ValidateApiKeyHeaderName(string headerName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(headerName);

      if (string.Equals(headerName, "Authorization", StringComparison.OrdinalIgnoreCase)
         || string.Equals(headerName, "Cookie", StringComparison.OrdinalIgnoreCase))
      {
         throw new ArgumentException("ApiKeyHeaderName cannot be 'Authorization' or 'Cookie'.", nameof(headerName));
      }

      for (var i = 0; i < headerName.Length; i++)
      {
         var ch = headerName[i];

         if (ch <= 0x20
            || ch >= 0x7F
            || ch is '(' or ')' or '<' or '>' or '@' or ',' or ';' or ':' or '\\' or '"' or '/' or '[' or ']' or '?' or '=' or '{' or '}')
         {
            throw new ArgumentException("ApiKeyHeaderName must be a valid HTTP header token.", nameof(headerName));
         }
      }
   }

   private static void ValidateSessionCookieName(string cookieName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(cookieName);

      for (var i = 0; i < cookieName.Length; i++)
      {
         var ch = cookieName[i];

         if (ch <= 0x20
            || ch >= 0x7F
            || ch is '(' or ')' or '<' or '>' or '@' or ',' or ';' or ':' or '\\' or '"' or '/' or '[' or ']' or '?' or '=' or '{' or '}')
         {
            throw new ArgumentException("SessionCookieName must be a valid RFC 6265 cookie name token.", nameof(cookieName));
         }
      }
   }

   private static bool RequiresCookieCsrfValidation(HttpContext context)
      => IsUnsafeMethod(context.Request.Method)
         || context.WebSockets.IsWebSocketRequest
         || context.Request.Headers.ContainsKey("Upgrade");

   private static bool IsUnsafeMethod(string method)
      => !(HttpMethods.IsGet(method)
         || HttpMethods.IsHead(method)
         || HttpMethods.IsOptions(method)
         || HttpMethods.IsTrace(method));

   private static bool IsValidSameOriginRequest(HttpContext context, bool requireOriginHeaders)
   {
      var hasSecFetchSite = context.Request.Headers.TryGetValue("Sec-Fetch-Site", out var sfsValues) && sfsValues.Count > 0;

      if (hasSecFetchSite)
      {
         if (sfsValues.Count > 1)
         {
            return false;
         }

         if (!string.Equals(sfsValues[0], "same-origin", StringComparison.OrdinalIgnoreCase))
         {
            return false;
         }
      }

      var hasOrigin = context.Request.Headers.TryGetValue("Origin", out var originValues) && originValues.Count > 0;

      if (hasOrigin)
      {
         if (originValues.Count > 1 || !IsSameOriginUri(originValues[0], context, requireRootPathOnly: true))
         {
            return false;
         }
      }

      var hasReferer = context.Request.Headers.TryGetValue("Referer", out var refererValues) && refererValues.Count > 0;

      if (hasReferer)
      {
         if (refererValues.Count > 1 || !IsSameOriginUri(refererValues[0], context, requireRootPathOnly: false))
         {
            return false;
         }
      }

      if (requireOriginHeaders && !hasSecFetchSite && !hasOrigin && !hasReferer)
      {
         return false;
      }

      return true;
   }

   private static bool IsSameOriginUri(string? rawUri, HttpContext context, bool requireRootPathOnly)
   {
      if (string.IsNullOrWhiteSpace(rawUri) || !context.Request.Host.HasValue)
      {
         return false;
      }

      var expectedRaw = $"{context.Request.Scheme}://{context.Request.Host.Value}";

      if (!Uri.TryCreate(rawUri, UriKind.Absolute, out var candidateUri)
         || !Uri.TryCreate(expectedRaw, UriKind.Absolute, out var expectedUri)
         || !string.IsNullOrEmpty(candidateUri.UserInfo))
      {
         return false;
      }

      if (requireRootPathOnly
         && (!string.IsNullOrEmpty(candidateUri.Query)
            || !string.IsNullOrEmpty(candidateUri.Fragment)
            || !string.Equals(candidateUri.AbsolutePath, "/", StringComparison.Ordinal)))
      {
         return false;
      }

      return string.Equals(candidateUri.Scheme, expectedUri.Scheme, StringComparison.OrdinalIgnoreCase)
         && string.Equals(candidateUri.IdnHost, expectedUri.IdnHost, StringComparison.OrdinalIgnoreCase)
         && candidateUri.Port == expectedUri.Port;
   }

   private static async Task WriteCsrfForbiddenAsync(HttpContext context)
   {
      context.Response.StatusCode = StatusCodes.Status403Forbidden;
      context.Response.Headers.CacheControl = "no-store";
      context.Response.Headers.XContentTypeOptions = "nosniff";
      context.Response.ContentType = "application/json; charset=utf-8";
      await context.Response.WriteAsync(
         "{\"error\":\"forbidden\",\"reason\":\"CsrfRejected\"}",
         Encoding.UTF8,
         context.RequestAborted).ConfigureAwait(false);
   }

   private static async Task WriteUnauthorizedAsync(HttpContext context, TokenErrorCode errorCode)
   {
      context.Response.StatusCode = StatusCodes.Status401Unauthorized;
      context.Response.Headers.WWWAuthenticate = "Bearer";
      context.Response.Headers.CacheControl = "no-store";
      context.Response.Headers.XContentTypeOptions = "nosniff";
      context.Response.ContentType = "application/json; charset=utf-8";
      var body = $"{{\"error\":\"unauthorized\",\"code\":\"{errorCode.ToFastString()}\"}}";
      await context.Response.WriteAsync(body, Encoding.UTF8, context.RequestAborted).ConfigureAwait(false);
   }
}
