using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Beskar.Pipelines.Contracts.Models;

namespace Beskar.Tokens.Pipelines;

internal static class PipelinePrincipalOrigin
{
   private static readonly object ApiKeyMarker = new();
   private static readonly ConditionalWeakTable<PipelinePrincipal, object> ApiKeyPrincipals = new();
   private static readonly ConditionalWeakTable<string[], object> ApiKeyScopeArrays = new();
   private static readonly ConditionalWeakTable<string, object> ApiKeyTokenIdInstances = new();

   public static string CreateTrackedApiKeyTokenId(string publicId)
   {
      var tracked = new string(publicId.AsSpan());
      ApiKeyTokenIdInstances.AddOrUpdate(tracked, ApiKeyMarker);
      return tracked;
   }

   public static string[] CreateTrackedApiKeyScopes(string[] scopes)
   {
      if (scopes.Length == 0)
      {
         return [];
      }

      var copy = new string[scopes.Length];
      scopes.CopyTo(copy, 0);
      ApiKeyScopeArrays.AddOrUpdate(copy, ApiKeyMarker);
      return copy;
   }

   public static void MarkApiKey(PipelinePrincipal principal)
   {
      ApiKeyPrincipals.AddOrUpdate(principal, ApiKeyMarker);

      if (MemoryMarshal.TryGetArray(principal.Scopes, out var segment) && segment.Array is { Length: > 0 })
      {
         ApiKeyScopeArrays.AddOrUpdate(segment.Array, ApiKeyMarker);
      }

      if (!string.IsNullOrEmpty(principal.TokenId))
      {
         ApiKeyTokenIdInstances.AddOrUpdate(principal.TokenId, ApiKeyMarker);
      }
   }

   public static bool IsApiKey(PipelinePrincipal principal)
   {
      if (ApiKeyPrincipals.TryGetValue(principal, out _))
      {
         return true;
      }

      if (!string.IsNullOrEmpty(principal.TokenId)
         && ApiKeyTokenIdInstances.TryGetValue(principal.TokenId, out _))
      {
         return true;
      }

      return MemoryMarshal.TryGetArray(principal.Scopes, out var segment)
         && segment.Array is { Length: > 0 }
         && ApiKeyScopeArrays.TryGetValue(segment.Array, out _);
   }
}
