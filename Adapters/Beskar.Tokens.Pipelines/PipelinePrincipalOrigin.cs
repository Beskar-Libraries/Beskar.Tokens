using System.Runtime.CompilerServices;
using Beskar.Pipelines.Contracts.Models;

namespace Beskar.Tokens.Pipelines;

internal static class PipelinePrincipalOrigin
{
   private static readonly object ApiKeyMarker = new();
   private static readonly ConditionalWeakTable<PipelinePrincipal, object> ApiKeyPrincipals = new();

   public static void MarkApiKey(PipelinePrincipal principal)
      => ApiKeyPrincipals.AddOrUpdate(principal, ApiKeyMarker);

   public static bool IsApiKey(PipelinePrincipal principal)
      => ApiKeyPrincipals.TryGetValue(principal, out _);
}
