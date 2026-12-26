using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Pipelines.Contracts.Interfaces;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Pipelines;

/// <summary>
/// Unified <see cref="ITokenAuthenticator"/> for <c>Beskar.Pipelines</c> authenticating PASETO v3/v4 tokens,
/// RFC 7519 JWTs, and prefixed API keys (<c>bsk_live_...</c>) through one zero-reflection entry point.
/// </summary>
public sealed class CompositePipelineTokenAuthenticator : ITokenAuthenticator
{
   /// <summary>Scope prefix used when embedding a compact compiled permission mask onto <see cref="PipelinePrincipal.Scopes"/>.</summary>
   public const string PermissionMaskScopePrefix = "prm:";

   private const string StrippedReservedScopeSentinel = "__beskar_reserved_scope_stripped__";
   private const int MaxApiKeyTokenLength = 4096;
   private static readonly TimeSpan MaxExpirySafetyMargin = TimeSpan.FromDays(1);

   private readonly IJwtTokenService? _jwtService;
   private readonly IPasetoTokenService? _pasetoService;
   private readonly IApiKeyService? _apiKeyService;
   private readonly TimeProvider _timeProvider;
   private readonly CompositePipelineTokenOptions _options;

   /// <summary>Initializes a new <see cref="CompositePipelineTokenAuthenticator"/>.</summary>
   public CompositePipelineTokenAuthenticator(
      IJwtTokenService? jwtService = null,
      IPasetoTokenService? pasetoService = null,
      IApiKeyService? apiKeyService = null,
      TimeProvider? timeProvider = null,
      CompositePipelineTokenOptions? options = null)
   {
      if (jwtService is null && pasetoService is null && apiKeyService is null)
      {
         throw new ArgumentException("At least one token service (JWT, PASETO, or API Key) must be provided.");
      }

      _jwtService = jwtService;
      _pasetoService = pasetoService;
      _apiKeyService = apiKeyService;
      _timeProvider = timeProvider ?? TimeProvider.System;
      _options = options ?? new CompositePipelineTokenOptions();

      if (_options.DefaultIssueFormat is not (TokenFormat.Jwt
         or TokenFormat.PasetoV3Local
         or TokenFormat.PasetoV3Public
         or TokenFormat.PasetoV4Local
         or TokenFormat.PasetoV4Public))
      {
         throw new ArgumentOutOfRangeException(
            nameof(options),
            $"DefaultIssueFormat '{_options.DefaultIssueFormat.ToFastString()}' is not a supported issuable token format.");
      }
   }

   /// <inheritdoc />
   public string IssueToken(PipelinePrincipal principal)
   {
      ArgumentNullException.ThrowIfNull(principal);

      if (!principal.IsAuthenticated || string.IsNullOrWhiteSpace(principal.UserId))
      {
         throw new ArgumentException("Cannot issue a token for an anonymous principal.", nameof(principal));
      }

      if (PipelinePrincipalOrigin.IsApiKey(principal))
      {
         throw new ArgumentException("Cannot issue a bearer token directly from an API-key principal.", nameof(principal));
      }

      var now = _timeProvider.GetUtcNow();
      var lifetime = principal.ExpiresAtUtc - now;

      if (lifetime <= TimeSpan.Zero)
      {
         throw new ArgumentException("Principal ExpiresAtUtc must be in the future.", nameof(principal));
      }

      var maxSafeLifetime = DateTimeOffset.MaxValue - now - MaxExpirySafetyMargin;

      if (maxSafeLifetime > TimeSpan.Zero && lifetime > maxSafeLifetime)
      {
         lifetime = maxSafeLifetime;
      }

      ExtractScopesAndMask(principal.Scopes.Span, out var scopes, out var prmMask);

      if (_options.DefaultIssueFormat == TokenFormat.Jwt)
      {
         if (_jwtService is null)
         {
            throw new InvalidOperationException("JWT issuance is configured but no IJwtTokenService is registered.");
         }

         var jwtRes = _jwtService.Issue(new JwtIssueRequest
         {
            Algorithm = _options.DefaultJwtAlgorithm,
            Subject = principal.UserId,
            Issuer = _options.Issuer,
            Audiences = string.IsNullOrEmpty(_options.Audience) ? [] : [_options.Audience],
            TokenId = principal.TokenId,
            TenantId = principal.TenantId,
            Lifetime = lifetime,
            Roles = [.. principal.Roles.Span],
            Scopes = scopes,
            PermissionMask = prmMask,
            CustomClaims = string.IsNullOrEmpty(principal.DisplayName)
               ? []
               : [new TokenClaim("name", principal.DisplayName)]
         });

         if (jwtRes.Failed)
         {
            throw new InvalidOperationException(jwtRes.Error.Message);
         }

         return jwtRes.Success;
      }

      if (_pasetoService is null)
      {
         throw new InvalidOperationException("PASETO issuance is configured but no IPasetoTokenService is registered.");
      }

      var (version, purpose) = _options.DefaultIssueFormat switch
      {
         TokenFormat.PasetoV3Local => (PasetoVersion.V3, PasetoPurpose.Local),
         TokenFormat.PasetoV3Public => (PasetoVersion.V3, PasetoPurpose.Public),
         TokenFormat.PasetoV4Public => (PasetoVersion.V4, PasetoPurpose.Public),
         TokenFormat.PasetoV4Local => (PasetoVersion.V4, PasetoPurpose.Local),
         _ => throw new InvalidOperationException($"Unsupported PASETO issue format '{_options.DefaultIssueFormat.ToFastString()}'.")
      };

      var pasetoRes = _pasetoService.Issue(new PasetoIssueRequest
      {
         Version = version,
         Purpose = purpose,
         Subject = principal.UserId,
         Issuer = _options.Issuer,
         Audience = _options.Audience,
         TokenId = principal.TokenId,
         TenantId = principal.TenantId,
         Lifetime = lifetime,
         Roles = [.. principal.Roles.Span],
         Scopes = scopes,
         PermissionMask = prmMask,
         CustomClaims = string.IsNullOrEmpty(principal.DisplayName)
            ? []
            : [new TokenClaim("name", principal.DisplayName)]
      });

      if (pasetoRes.Failed)
      {
         throw new InvalidOperationException(pasetoRes.Error.Message);
      }

      return pasetoRes.Success;
   }

   /// <inheritdoc />
   public bool TryAuthenticate(ReadOnlySpan<char> token, [NotNullWhen(true)] out PipelinePrincipal? principal)
   {
      principal = null;

      if (token.IsEmpty || ContainsControlChars(token))
      {
         return false;
      }

      token = TrimAsciiSpaces(token);

      if (token.IsEmpty)
      {
         return false;
      }

      if (_pasetoService is not null
         && (token.StartsWith("v4.", StringComparison.Ordinal) || token.StartsWith("v3.", StringComparison.Ordinal)))
      {
         var res = _pasetoService.Validate(token, _options.PasetoValidation);

         if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Subject))
         {
            return false;
         }

         var v = res.Success;
         var scopes = AppendMaskScopeIfPresent(v.Scopes, v.PermissionMask);
         var displayName = FindClaimValue(v.CustomClaims, "name") ?? v.Subject;
         principal = new PipelinePrincipal(
            v.Subject,
            displayName,
            v.TenantId,
            v.Roles,
            scopes,
            v.ExpiresAtUtc ?? DateTimeOffset.MaxValue,
            v.TokenId);
         return true;
      }

      if (_jwtService is not null
         && !token.StartsWith("v4.", StringComparison.Ordinal)
         && !token.StartsWith("v3.", StringComparison.Ordinal)
         && HasTwoDots(token))
      {
         var res = _jwtService.Validate(token, _options.JwtValidation);

         if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Subject))
         {
            return false;
         }

         var v = res.Success;
         var scopes = AppendMaskScopeIfPresent(v.Scopes, v.PermissionMask);
         var displayName = FindClaimValue(v.CustomClaims, "name") ?? v.Subject;
         principal = new PipelinePrincipal(
            v.Subject,
            displayName,
            v.TenantId,
            v.Roles,
            scopes,
            v.ExpiresAtUtc ?? DateTimeOffset.MaxValue,
            v.TokenId);
         return true;
      }

      if (_apiKeyService is not null
         && token.Length <= MaxApiKeyTokenLength
         && !token.StartsWith("v4.", StringComparison.Ordinal)
         && !token.StartsWith("v3.", StringComparison.Ordinal)
         && !HasTwoDots(token)
         && HasApiKeyShape(token))
      {
         var rented = ArrayPool<char>.Shared.Rent(token.Length);

         try
         {
            token.CopyTo(rented);
            var mem = rented.AsMemory(0, token.Length);
            Result<ApiKeyValidationResult, TokenError> res;
            var prevSyncContext = SynchronizationContext.Current;

            if (prevSyncContext is not null)
            {
               SynchronizationContext.SetSynchronizationContext(null);

               try
               {
                  var task = _apiKeyService.ValidateAsync(mem, _options.ApiKeyValidation);
                  res = task.IsCompletedSuccessfully
                     ? task.Result
                     : task.AsTask().GetAwaiter().GetResult();
               }
               finally
               {
                  SynchronizationContext.SetSynchronizationContext(prevSyncContext);
               }
            }
            else
            {
               var task = _apiKeyService.ValidateAsync(mem, _options.ApiKeyValidation);
               res = task.IsCompletedSuccessfully
                  ? task.Result
                  : task.AsTask().GetAwaiter().GetResult();
            }

            if (res.Failed || string.IsNullOrWhiteSpace(res.Success.Record.OwnerId))
            {
               return false;
            }

            var rec = res.Success.Record;
            var scopes = AppendMaskScopeIfPresent(rec.Scopes, rec.PermissionMask);
            var trackedScopes = PipelinePrincipalOrigin.CreateTrackedApiKeyScopes(scopes);
            var trackedTokenId = PipelinePrincipalOrigin.CreateTrackedApiKeyTokenId(rec.PublicId);
            principal = new PipelinePrincipal(
               rec.OwnerId,
               string.IsNullOrEmpty(rec.Name) ? rec.OwnerId : rec.Name,
               rec.TenantId,
               [],
               trackedScopes,
               rec.ExpiresAtUtc ?? DateTimeOffset.MaxValue,
               trackedTokenId);
            PipelinePrincipalOrigin.MarkApiKey(principal);
            return true;
         }
         catch
         {
            principal = null;
            return false;
         }
         finally
         {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(rented.AsSpan(0, token.Length)));
            ArrayPool<char>.Shared.Return(rented);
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

   private static bool ContainsControlChars(ReadOnlySpan<char> span)
   {
      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (ch < 0x20 || ch >= 0x7F)
         {
            return true;
         }
      }

      return false;
   }

   private static ReadOnlySpan<char> TrimAsciiSpaces(ReadOnlySpan<char> span)
   {
      var left = 0;
      var right = span.Length;

      while (left < right && span[left] == ' ')
      {
         left++;
      }

      while (right > left && span[right - 1] == ' ')
      {
         right--;
      }

      return span[left..right];
   }

   private static void ExtractScopesAndMask(ReadOnlySpan<string> allScopes, out string[] cleanScopes, out string? permissionMask)
   {
      permissionMask = null;

      if (allScopes.IsEmpty)
      {
         cleanScopes = [];
         return;
      }

      var list = new List<string>(allScopes.Length);

      for (var i = 0; i < allScopes.Length; i++)
      {
         var s = allScopes[i];

         if (string.IsNullOrWhiteSpace(s))
         {
            continue;
         }

         if (s.StartsWith(PermissionMaskScopePrefix, StringComparison.OrdinalIgnoreCase))
         {
            if (permissionMask is not null)
            {
               throw new ArgumentException("Principal scopes cannot contain multiple embedded permission masks.", nameof(allScopes));
            }

            var rawMask = s[PermissionMaskScopePrefix.Length..];

            if (string.IsNullOrWhiteSpace(rawMask))
            {
               throw new ArgumentException("Embedded permission mask scope cannot be empty.", nameof(allScopes));
            }

            permissionMask = rawMask;
         }
         else
         {
            list.Add(s);
         }
      }

      cleanScopes = list.Count == 0 ? [] : list.ToArray();
   }

   private static string[] AppendMaskScopeIfPresent(string[] scopes, string? permissionMask)
   {
      var cleanCount = 0;
      var hadReservedPrefix = false;

      for (var i = 0; i < scopes.Length; i++)
      {
         var scope = scopes[i];

         if (string.IsNullOrEmpty(scope))
         {
            continue;
         }

         if (scope.StartsWith(PermissionMaskScopePrefix, StringComparison.OrdinalIgnoreCase))
         {
            hadReservedPrefix = true;
            continue;
         }

         cleanCount++;
      }

      var hasMask = !string.IsNullOrEmpty(permissionMask);
      var needsAttenuationSentinel = hadReservedPrefix && cleanCount == 0;

      if (!hasMask && !needsAttenuationSentinel && cleanCount == scopes.Length)
      {
         return scopes;
      }

      var result = new string[cleanCount + (needsAttenuationSentinel ? 1 : 0) + (hasMask ? 1 : 0)];
      var pos = 0;

      for (var i = 0; i < scopes.Length; i++)
      {
         var scope = scopes[i];

         if (!string.IsNullOrEmpty(scope)
            && !scope.StartsWith(PermissionMaskScopePrefix, StringComparison.OrdinalIgnoreCase))
         {
            result[pos++] = scope;
         }
      }

      if (needsAttenuationSentinel)
      {
         result[pos++] = StrippedReservedScopeSentinel;
      }

      if (hasMask)
      {
         result[pos] = PermissionMaskScopePrefix + permissionMask;
      }

      return result;
   }

   private static string? FindClaimValue(TokenClaim[] claims, string name)
   {
      for (var i = 0; i < claims.Length; i++)
      {
         if (string.Equals(claims[i].Name, name, StringComparison.Ordinal))
         {
            return claims[i].Value;
         }
      }

      return null;
   }
}
