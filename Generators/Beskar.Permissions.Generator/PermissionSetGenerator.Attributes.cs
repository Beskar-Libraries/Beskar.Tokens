using Microsoft.CodeAnalysis;

namespace Beskar.Permissions.Generator;

public sealed partial class PermissionSetGenerator
{
   internal const string PermissionSetAttributeMetadataName = "Beskar.Permissions.Contracts.Attributes.PermissionSetAttribute";
   internal const string PermissionAttributeMetadataName = "Beskar.Permissions.Contracts.Attributes.PermissionAttribute";
   internal const string PermissionRoleAttributeMetadataName = "Beskar.Permissions.Contracts.Attributes.PermissionRoleAttribute";
   internal const string ObsoleteAttributeMetadataName = "System.ObsoleteAttribute";
   internal const string FlagsAttributeMetadataName = "System.FlagsAttribute";

   private static bool IsAttribute(AttributeData attribute, string metadataName)
   {
      var attrClass = attribute.AttributeClass;

      if (attrClass is null)
      {
         return false;
      }

      return MatchesMetadataName(attrClass, metadataName);
   }

   private static bool MatchesMetadataName(INamedTypeSymbol symbol, string fullMetadataName)
   {
      if (symbol.ContainingType is not null)
      {
         return false;
      }

      var span = fullMetadataName.AsSpan();
      var dot = span.LastIndexOf('.');

      if (dot < 0)
      {
         return symbol.ContainingNamespace.IsGlobalNamespace
            && string.Equals(symbol.MetadataName, fullMetadataName, StringComparison.Ordinal);
      }

      if (!symbol.MetadataName.AsSpan().SequenceEqual(span[(dot + 1)..]))
      {
         return false;
      }

      var nsSpan = span[..dot];
      var currentNs = symbol.ContainingNamespace;

      while (true)
      {
         if (currentNs is null || currentNs.IsGlobalNamespace)
         {
            return false;
         }

         var prevDot = nsSpan.LastIndexOf('.');

         if (prevDot < 0)
         {
            return currentNs.Name.AsSpan().SequenceEqual(nsSpan)
               && currentNs.ContainingNamespace.IsGlobalNamespace;
         }

         if (!currentNs.Name.AsSpan().SequenceEqual(nsSpan[(prevDot + 1)..]))
         {
            return false;
         }

         nsSpan = nsSpan[..prevDot];
         currentNs = currentNs.ContainingNamespace;
      }
   }
}
