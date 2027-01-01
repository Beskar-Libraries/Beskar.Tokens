using System.Globalization;
using System.Text;
using Beskar.Permissions.Generator.Helpers.Diagnostics;
using Beskar.Permissions.Generator.Helpers.Memory;
using Beskar.Permissions.Generator.Models;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Permissions.Generator;

public sealed partial class PermissionSetGenerator
{
   private static MaybeSpec<PermissionSetSpec> Transform(GeneratorAttributeSyntaxContext context, CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (context.TargetSymbol is not INamedTypeSymbol enumSymbol || enumSymbol.TypeKind != TypeKind.Enum)
      {
         return DiagnosticBuilder<PermissionSetSpec>.CreateEmpty();
      }

      using var diagnostics = DiagnosticBuilder<PermissionSetSpec>.Create();
      var enumLocation = context.TargetNode.GetLocation();

      if (!TryValidateAccessibilityAndContainers(enumSymbol, enumLocation, diagnostics, out var accessibilityKeyword))
      {
         return diagnostics.Build();
      }

      if (FindAttribute(enumSymbol.GetAttributes(), FlagsAttributeMetadataName) is not null)
      {
         diagnostics.Add(
            InvalidTargetType.Id,
            enumLocation,
            enumSymbol.Name,
            "enum decorated with [PermissionSet] must use sequential bit indices (0..511), not [Flags] power-of-two values.");
         return diagnostics.Build();
      }

      var setAttr = FindAttribute(context.Attributes, PermissionSetAttributeMetadataName);

      if (setAttr is null)
      {
         return DiagnosticBuilder<PermissionSetSpec>.CreateEmpty();
      }

      var widthOption = 0;
      string? scopePrefix = null;
      string? customMaskTypeName = null;
      var generateJsonConverter = true;
      var generateCatalog = true;

      for (var i = 0; i < setAttr.NamedArguments.Length; i++)
      {
         var named = setAttr.NamedArguments[i];

         switch (named.Key)
         {
            case "Width":
               if (named.Value.Value is byte b)
               {
                  widthOption = b;
               }
               else if (named.Value.Value is int iv)
               {
                  widthOption = iv;
               }

               break;

            case "Prefix":
               scopePrefix = named.Value.Value as string;
               break;

            case "MaskTypeName":
               customMaskTypeName = named.Value.Value as string;
               break;

            case "GenerateJsonConverter":
               if (named.Value.Value is bool gjc)
               {
                  generateJsonConverter = gjc;
               }

               break;

            case "GenerateCatalog":
               if (named.Value.Value is bool gc)
               {
                  generateCatalog = gc;
               }

               break;
         }
      }

      var defaultBaseName = BuildDefaultBaseName(enumSymbol);
      var maskTypeName = string.IsNullOrEmpty(customMaskTypeName)
         ? defaultBaseName + "Mask"
         : customMaskTypeName!;
      var companionBaseName = string.IsNullOrEmpty(customMaskTypeName)
         ? defaultBaseName
         : DeriveCompanionBaseName(maskTypeName);
      var catalogTypeName = companionBaseName + "Catalog";
      var extensionsTypeName = companionBaseName + "PermissionExtensions";
      var converterTypeName = maskTypeName + "JsonConverter";

      if (!IsValidMaskTypeName(maskTypeName)
         || HasTypeNameCollision(
            enumSymbol,
            maskTypeName,
            catalogTypeName,
            extensionsTypeName,
            converterTypeName,
            generateCatalog,
            generateJsonConverter))
      {
         diagnostics.Add(InvalidMaskTypeName.Id, enumLocation, maskTypeName, enumSymbol.Name);
         return diagnostics.Build();
      }

      string? normalizedPrefix = null;

      if (!string.IsNullOrWhiteSpace(scopePrefix))
      {
         var trimmedPrefix = scopePrefix!.Trim().TrimEnd(':');

         if (!IsValidScopeName(trimmedPrefix))
         {
            diagnostics.Add(InvalidScopeName.Id, enumLocation, enumSymbol.Name, "Prefix", scopePrefix!);
            return diagnostics.Build();
         }

         normalizedPrefix = trimmedPrefix;
      }

      var explicitCapacity = widthOption switch
      {
         1 => 128,
         2 => 256,
         _ => 512
      };
      var rawMembers = new List<RawMemberEntry>(32);
      var bitToMember = new Dictionary<int, string>();
      var enumValueToMember = new Dictionary<ulong, string>();
      var scopeToMember = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
      var memberNameToIndex = new Dictionary<string, int>(StringComparer.Ordinal);
      var hasError = false;
      var maxBitIndex = -1;

      var members = enumSymbol.GetMembers();

      for (var i = 0; i < members.Length; i++)
      {
         ct.ThrowIfCancellationRequested();

         if (members[i] is not IFieldSymbol field || !field.IsConst || !field.HasConstantValue)
         {
            continue;
         }

         var fieldLocation = field.Locations.Length > 0 ? field.Locations[0] : enumLocation;
         var permAttr = FindAttribute(field.GetAttributes(), PermissionAttributeMetadataName);
         var isDeprecated = FindAttribute(field.GetAttributes(), ObsoleteAttributeMetadataName) is not null;

         string? explicitName = null;
         var explicitBit = 0;
         var hasExplicitBit = false;
         string? category = null;
         string? description = null;
         string[] implies = [];

         if (permAttr is not null)
         {
            if (permAttr.ConstructorArguments.Length > 0 && permAttr.ConstructorArguments[0].Value is string ctorName)
            {
               explicitName = ctorName;
            }

            for (var j = 0; j < permAttr.NamedArguments.Length; j++)
            {
               var arg = permAttr.NamedArguments[j];

               switch (arg.Key)
               {
                  case "Name":
                     explicitName = arg.Value.Value as string;
                     break;

                  case "Bit":
                     if (arg.Value.Value is int bitVal && bitVal != -1)
                     {
                        explicitBit = bitVal;
                        hasExplicitBit = true;
                     }

                     break;

                  case "Category":
                     category = arg.Value.Value as string;
                     break;

                  case "Description":
                     description = arg.Value.Value as string;
                     break;

                  case "Implies":
                     implies = ExtractStringArray(arg.Value);
                     break;
               }
            }
         }

         var resolvedBit = hasExplicitBit
            ? (long)explicitBit
            : ConvertToInt64(field.ConstantValue);

         if (resolvedBit < 0)
         {
            diagnostics.Add(
               NegativeBitIndex.Id,
               fieldLocation,
               enumSymbol.Name,
               field.Name,
               resolvedBit.ToString(CultureInfo.InvariantCulture));
            hasError = true;
            continue;
         }

         if (resolvedBit >= explicitCapacity)
         {
            var bitDisplay = hasExplicitBit
               ? resolvedBit.ToString(CultureInfo.InvariantCulture)
               : FormatConstantValue(field.ConstantValue);

            diagnostics.Add(
               BitIndexExceedsCapacity.Id,
               fieldLocation,
               enumSymbol.Name,
               field.Name,
               bitDisplay,
               explicitCapacity.ToString(CultureInfo.InvariantCulture));
            hasError = true;
            continue;
         }

         var bitIndex = (int)resolvedBit;

         if (bitToMember.TryGetValue(bitIndex, out var existingMemberForBit))
         {
            diagnostics.Add(
               DuplicateBitIndex.Id,
               fieldLocation,
               enumSymbol.Name,
               field.Name,
               bitIndex.ToString(CultureInfo.InvariantCulture),
               existingMemberForBit);
            hasError = true;
            continue;
         }

         var baseScopeName = string.IsNullOrEmpty(explicitName)
            ? DeriveDefaultScopeName(field.Name)
            : explicitName!;

         var scopeName = normalizedPrefix is not null && !baseScopeName.StartsWith(normalizedPrefix + ":", StringComparison.OrdinalIgnoreCase)
            ? normalizedPrefix + ":" + baseScopeName
            : baseScopeName;

         if (!IsValidScopeName(scopeName))
         {
            diagnostics.Add(InvalidScopeName.Id, fieldLocation, enumSymbol.Name, field.Name, scopeName);
            hasError = true;
            continue;
         }

         if (scopeToMember.TryGetValue(scopeName, out var existingIndex))
         {
            diagnostics.Add(
               DuplicateScopeName.Id,
               fieldLocation,
               enumSymbol.Name,
               field.Name,
               scopeName,
               rawMembers[existingIndex].MemberName);
            hasError = true;
            continue;
         }

         var rawEnumValue = ConvertToRawUInt64(field.ConstantValue);

         if (enumValueToMember.TryGetValue(rawEnumValue, out var existingMemberForValue))
         {
            diagnostics.Add(
               DuplicateBitIndex.Id,
               fieldLocation,
               enumSymbol.Name,
               field.Name,
               FormatConstantValue(field.ConstantValue),
               existingMemberForValue);
            hasError = true;
            continue;
         }

         var entryIndex = rawMembers.Count;
         bitToMember[bitIndex] = field.Name;
         enumValueToMember[rawEnumValue] = field.Name;
         scopeToMember[scopeName] = entryIndex;
         memberNameToIndex[field.Name] = entryIndex;

         if (bitIndex > maxBitIndex)
         {
            maxBitIndex = bitIndex;
         }

         rawMembers.Add(new RawMemberEntry(
            bitIndex,
            field.Name,
            scopeName,
            category,
            description,
            isDeprecated,
            implies,
            fieldLocation));
      }

      if (hasError)
      {
         return diagnostics.Build();
      }

      var bitWidth = widthOption switch
      {
         1 => 128,
         2 => 256,
         3 => 512,
         _ => maxBitIndex >= 256 ? 512 : maxBitIndex >= 128 ? 256 : 128
      };
      var allMask = BitMask512Spec.Empty;

      for (var i = 0; i < rawMembers.Count; i++)
      {
         allMask = allMask.Union(BitMask512Spec.FromBit(rawMembers[i].BitIndex));
      }

      var directImplies = new int[rawMembers.Count][];
      var hasAnyImplications = false;

      for (var i = 0; i < rawMembers.Count; i++)
      {
         var entry = rawMembers[i];

         if (entry.Implies.Length == 0)
         {
            directImplies[i] = [];
            continue;
         }

         var resolvedTargets = new List<int>(entry.Implies.Length);

         for (var j = 0; j < entry.Implies.Length; j++)
         {
            var token = entry.Implies[j];

            if (!TryResolveSingleMemberIndex(token, memberNameToIndex, scopeToMember, out var targetIdx))
            {
               diagnostics.Add(
                  UnknownPermissionOrRoleReference.Id,
                  entry.Location,
                  token,
                  entry.MemberName,
                  enumSymbol.Name);
               hasError = true;
               continue;
            }

            if (targetIdx == i)
            {
               diagnostics.Add(
                  CircularReferenceDetected.Id,
                  entry.Location,
                  "permission implication",
                  entry.MemberName,
                  enumSymbol.Name);
               hasError = true;
               continue;
            }

            resolvedTargets.Add(targetIdx);
            hasAnyImplications = true;
         }

         directImplies[i] = resolvedTargets.ToArray();
      }

      if (hasError)
      {
         return diagnostics.Build();
      }

      var closures = new BitMask512Spec[rawMembers.Count];
      var visitState = new byte[rawMembers.Count];

      for (var i = 0; i < rawMembers.Count; i++)
      {
         if (!ComputeImplicationClosure(i, rawMembers, directImplies, closures, visitState, enumSymbol.Name, diagnostics))
         {
            hasError = true;
         }
      }

      if (hasError)
      {
         return diagnostics.Build();
      }

      var usedStructIdentifiers = CreateReservedStructIdentifiers(maskTypeName, bitWidth);
      var memberSpecs = new PermissionMemberSpec[rawMembers.Count];

      for (var i = 0; i < rawMembers.Count; i++)
      {
         var e = rawMembers[i];
         var enumExpr = EscapeKeyword(e.MemberName);
         var propId = AllocateMemberPropertyIdentifier(e.MemberName, usedStructIdentifiers);

         memberSpecs[i] = new PermissionMemberSpec(
            e.BitIndex,
            e.MemberName,
            enumExpr,
            propId,
            e.ScopeName,
            e.Category,
            e.Description,
            e.IsDeprecated,
            closures[i]);
      }

      Array.Sort(memberSpecs, static (a, b) => a.BitIndex.CompareTo(b.BitIndex));

      var wildcardBuckets = BuildWildcards(memberSpecs, allMask, normalizedPrefix);

      var roleSpecs = ResolveRoles(
         enumSymbol,
         enumLocation,
         rawMembers,
         closures,
         memberNameToIndex,
         scopeToMember,
         wildcardBuckets,
         allMask,
         usedStructIdentifiers,
         diagnostics,
         ref hasError,
         ct);

      if (hasError)
      {
         return diagnostics.Build();
      }

      var wildcardSpecs = BuildWildcardSpecs(wildcardBuckets, memberSpecs, usedStructIdentifiers);

      var ns = enumSymbol.ContainingNamespace.IsGlobalNamespace
         ? string.Empty
         : enumSymbol.ContainingNamespace.ToDisplayString();

      var enumGlobalTypeName = enumSymbol.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
      var hintFileName = BuildHintFileName(enumSymbol, maskTypeName);
      var isExhaustiveByteEnum = enumSymbol.EnumUnderlyingType?.SpecialType is SpecialType.System_Byte or SpecialType.System_SByte
         && memberSpecs.Length == 256;

      var spec = new PermissionSetSpec(
         Namespace: ns,
         EnumName: enumSymbol.Name,
         EnumGlobalTypeName: enumGlobalTypeName,
         HintFileName: hintFileName,
         MaskTypeName: maskTypeName,
         CatalogTypeName: catalogTypeName,
         ExtensionsTypeName: extensionsTypeName,
         AccessibilityKeyword: accessibilityKeyword,
         BitWidth: bitWidth,
         GenerateJsonConverter: generateJsonConverter,
         GenerateCatalog: generateCatalog,
         HasAnyImplications: hasAnyImplications,
         IsExhaustiveByteEnum: isExhaustiveByteEnum,
         AllMask: allMask,
         Members: new SequenceArray<PermissionMemberSpec>(memberSpecs),
         Wildcards: new SequenceArray<PermissionWildcardSpec>(wildcardSpecs),
         Roles: new SequenceArray<PermissionRoleSpec>(roleSpecs));

      return diagnostics.Build(spec);
   }

   private static bool TryValidateAccessibilityAndContainers(
      INamedTypeSymbol enumSymbol,
      Location location,
      DiagnosticBuilder<PermissionSetSpec> diagnostics,
      out string accessibilityKeyword)
   {
      if (enumSymbol.IsFileLocal)
      {
         diagnostics.Add(
            InvalidTargetType.Id,
            location,
            enumSymbol.Name,
            "file-local enums cannot be decorated with [PermissionSet].");
         accessibilityKeyword = "internal";
         return false;
      }

      var allPublic = enumSymbol.DeclaredAccessibility == Accessibility.Public;

      if (!IsAccessibleForGeneration(enumSymbol.DeclaredAccessibility))
      {
         diagnostics.Add(
            InvalidTargetType.Id,
            location,
            enumSymbol.Name,
            "enum must be public or internal.");
         accessibilityKeyword = "internal";
         return false;
      }

      var container = enumSymbol.ContainingType;

      while (container is not null)
      {
         if (container.IsFileLocal)
         {
            diagnostics.Add(
               InvalidTargetType.Id,
               location,
               enumSymbol.Name,
               "enum cannot be nested inside a file-local containing type.");
            accessibilityKeyword = "internal";
            return false;
         }

         if (container.IsGenericType)
         {
            diagnostics.Add(
               InvalidTargetType.Id,
               location,
               enumSymbol.Name,
               "enum cannot be nested inside a generic containing type.");
            accessibilityKeyword = "internal";
            return false;
         }

         if (!IsAccessibleForGeneration(container.DeclaredAccessibility))
         {
            diagnostics.Add(
               InvalidTargetType.Id,
               location,
               enumSymbol.Name,
               "all containing types must be public or internal.");
            accessibilityKeyword = "internal";
            return false;
         }

         if (container.DeclaredAccessibility != Accessibility.Public)
         {
            allPublic = false;
         }

         container = container.ContainingType;
      }

      accessibilityKeyword = allPublic ? "public" : "internal";
      return true;
   }

   private static bool IsAccessibleForGeneration(Accessibility accessibility)
      => accessibility is Accessibility.Public or Accessibility.Internal or Accessibility.ProtectedOrInternal;

   private static bool ComputeImplicationClosure(
      int index,
      List<RawMemberEntry> members,
      int[][] directImplies,
      BitMask512Spec[] closures,
      byte[] visitState,
      string enumName,
      DiagnosticBuilder<PermissionSetSpec> diagnostics)
   {
      if (visitState[index] == 2)
      {
         return true;
      }

      if (visitState[index] == 1)
      {
         diagnostics.Add(
            CircularReferenceDetected.Id,
            members[index].Location,
            "permission implication",
            members[index].MemberName,
            enumName);
         return false;
      }

      visitState[index] = 1;
      var mask = BitMask512Spec.FromBit(members[index].BitIndex);
      var targets = directImplies[index];

      for (var i = 0; i < targets.Length; i++)
      {
         var target = targets[i];

         if (!ComputeImplicationClosure(target, members, directImplies, closures, visitState, enumName, diagnostics))
         {
            return false;
         }

         mask = mask.Union(closures[target]);
      }

      closures[index] = mask;
      visitState[index] = 2;
      return true;
   }

   private static Dictionary<string, WildcardBucket> BuildWildcards(
      PermissionMemberSpec[] members,
      BitMask512Spec allMask,
      string? normalizedPrefix)
   {
      var map = new Dictionary<string, WildcardBucket>(StringComparer.OrdinalIgnoreCase)
      {
         ["*"] = new WildcardBucket(allMask, "*")
      };

      for (var i = 0; i < members.Length; i++)
      {
         var scope = members[i].ScopeName;
         var bitMask = BitMask512Spec.FromBit(members[i].BitIndex);
         var colonIdx = scope.IndexOf(':');

         while (colonIdx > 0)
         {
            var pattern = scope.Substring(0, colonIdx) + ":*";

            if (map.TryGetValue(pattern, out var existing))
            {
               existing.Mask = existing.Mask.Union(bitMask);
               existing.Patterns.Add(pattern);
            }
            else
            {
               map[pattern] = new WildcardBucket(bitMask, pattern);
            }

            if (!string.IsNullOrEmpty(normalizedPrefix)
               && pattern.Length > normalizedPrefix!.Length
               && pattern[normalizedPrefix.Length] == ':'
               && pattern.StartsWith(normalizedPrefix, StringComparison.OrdinalIgnoreCase))
            {
               var prefixCased = normalizedPrefix + pattern.Substring(normalizedPrefix.Length);
               map[pattern].Patterns.Add(prefixCased);
            }

            colonIdx = scope.IndexOf(':', colonIdx + 1);
         }
      }

      return map;
   }

   private static PermissionWildcardSpec[] BuildWildcardSpecs(
      Dictionary<string, WildcardBucket> wildcardBuckets,
      PermissionMemberSpec[] members,
      HashSet<string> usedStructIdentifiers)
   {
      var memberScopes = new HashSet<string>(StringComparer.Ordinal);

      for (var i = 0; i < members.Length; i++)
      {
         memberScopes.Add(members[i].ScopeName);
      }

      var sortedBuckets = new List<(string CanonicalPattern, string[] Patterns, BitMask512Spec Mask)>(wildcardBuckets.Count);

      foreach (var pair in wildcardBuckets)
      {
         if (string.Equals(pair.Key, "*", StringComparison.Ordinal))
         {
            continue;
         }

         var patternsList = new List<string>(pair.Value.Patterns.Count);

         foreach (var candidate in pair.Value.Patterns)
         {
            if (!string.Equals(candidate, "*", StringComparison.Ordinal) && !memberScopes.Contains(candidate))
            {
               patternsList.Add(candidate);
            }
         }

         if (patternsList.Count == 0)
         {
            continue;
         }

         patternsList.Sort(StringComparer.Ordinal);
         sortedBuckets.Add((patternsList[0], patternsList.ToArray(), pair.Value.Mask));
      }

      sortedBuckets.Sort(static (a, b) => string.CompareOrdinal(a.CanonicalPattern, b.CanonicalPattern));

      var list = new PermissionWildcardSpec[sortedBuckets.Count];

      for (var i = 0; i < sortedBuckets.Count; i++)
      {
         var entry = sortedBuckets[i];
         var basePropId = "Wildcard" + ToPascalIdentifier(entry.CanonicalPattern.Substring(0, entry.CanonicalPattern.Length - 2));
         var propId = AllocateUniqueIdentifier(basePropId, usedStructIdentifiers);
         list[i] = new PermissionWildcardSpec(
            entry.CanonicalPattern,
            new SequenceArray<string>(entry.Patterns),
            propId,
            entry.Mask);
      }

      return list;
   }

   private static PermissionRoleSpec[] ResolveRoles(
      INamedTypeSymbol enumSymbol,
      Location enumLocation,
      List<RawMemberEntry> rawMembers,
      BitMask512Spec[] closures,
      Dictionary<string, int> memberNameToIndex,
      Dictionary<string, int> scopeToMember,
      Dictionary<string, WildcardBucket> wildcardBuckets,
      BitMask512Spec allMask,
      HashSet<string> usedStructIdentifiers,
      DiagnosticBuilder<PermissionSetSpec> diagnostics,
      ref bool hasError,
      CancellationToken ct)
   {
      var attrs = enumSymbol.GetAttributes();
      var rawRoles = new List<RawRoleEntry>();
      var roleNameToIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

      for (var i = 0; i < attrs.Length; i++)
      {
         ct.ThrowIfCancellationRequested();

         if (!IsAttribute(attrs[i], PermissionRoleAttributeMetadataName))
         {
            continue;
         }

         var roleAttr = attrs[i];
         var roleLocation = roleAttr.ApplicationSyntaxReference?.GetSyntax(ct).GetLocation() ?? enumLocation;

         if (roleAttr.ConstructorArguments.Length < 1 || roleAttr.ConstructorArguments[0].Value is not string roleName || string.IsNullOrWhiteSpace(roleName))
         {
            diagnostics.Add(
               UnknownPermissionOrRoleReference.Id,
               roleLocation,
               string.Empty,
               "[PermissionRole]",
               enumSymbol.Name);
            hasError = true;
            continue;
         }

         var trimmedRoleName = roleName.Trim();

         if (roleNameToIndex.ContainsKey(trimmedRoleName))
         {
            diagnostics.Add(DuplicateRoleName.Id, roleLocation, trimmedRoleName, enumSymbol.Name);
            hasError = true;
            continue;
         }

         var permissions = roleAttr.ConstructorArguments.Length >= 2
            ? ExtractStringArray(roleAttr.ConstructorArguments[1])
            : [];

         string[] inherits = [];
         string[] denies = [];
         string? description = null;

         for (var j = 0; j < roleAttr.NamedArguments.Length; j++)
         {
            var named = roleAttr.NamedArguments[j];

            switch (named.Key)
            {
               case "Inherits":
                  inherits = ExtractStringArray(named.Value);
                  break;

               case "Denies":
                  denies = ExtractStringArray(named.Value);
                  break;

               case "Description":
                  description = named.Value.Value as string;
                  break;
            }
         }

         roleNameToIndex[trimmedRoleName] = rawRoles.Count;
         rawRoles.Add(new RawRoleEntry(trimmedRoleName, permissions, inherits, denies, description, roleLocation));
      }

      if (rawRoles.Count == 0 || hasError)
      {
         return [];
      }

      var directMasks = new BitMask512Spec[rawRoles.Count];
      var denyMasks = new BitMask512Spec[rawRoles.Count];
      var inheritIndices = new int[rawRoles.Count][];

      for (var i = 0; i < rawRoles.Count; i++)
      {
         var role = rawRoles[i];
         var allowMask = BitMask512Spec.Empty;

         for (var j = 0; j < role.Permissions.Length; j++)
         {
            var token = role.Permissions[j];

            if (!TryResolvePermissionToken(
               token,
               rawMembers,
               closures,
               memberNameToIndex,
               scopeToMember,
               wildcardBuckets,
               allMask,
               expandImplications: false,
               out var resolvedMask,
               out var singleDeprecatedName))
            {
               diagnostics.Add(
                  UnknownPermissionOrRoleReference.Id,
                  role.Location,
                  token,
                  role.Name,
                  enumSymbol.Name);
               hasError = true;
               continue;
            }

            if (singleDeprecatedName is not null)
            {
               diagnostics.Add(
                  DeprecatedPermissionInRole.Id,
                  role.Location,
                  role.Name,
                  enumSymbol.Name,
                  singleDeprecatedName);
            }

            allowMask = allowMask.Union(resolvedMask);
         }

         var denyMask = BitMask512Spec.Empty;

         for (var j = 0; j < role.Denies.Length; j++)
         {
            var token = role.Denies[j];

            if (!TryResolvePermissionToken(
               token,
               rawMembers,
               closures,
               memberNameToIndex,
               scopeToMember,
               wildcardBuckets,
               allMask,
               expandImplications: false,
               out var resolvedDeny,
               out _))
            {
               diagnostics.Add(
                  UnknownPermissionOrRoleReference.Id,
                  role.Location,
                  token,
                  role.Name,
                  enumSymbol.Name);
               hasError = true;
               continue;
            }

            denyMask = denyMask.Union(resolvedDeny);
         }

         var resolvedInherits = new List<int>(role.Inherits.Length);

         for (var j = 0; j < role.Inherits.Length; j++)
         {
            var parentName = role.Inherits[j];

            if (!roleNameToIndex.TryGetValue(parentName, out var parentIdx))
            {
               diagnostics.Add(
                  UnknownPermissionOrRoleReference.Id,
                  role.Location,
                  parentName,
                  role.Name,
                  enumSymbol.Name);
               hasError = true;
               continue;
            }

            resolvedInherits.Add(parentIdx);
         }

         directMasks[i] = allowMask;
         denyMasks[i] = denyMask;
         inheritIndices[i] = resolvedInherits.ToArray();
      }

      if (hasError)
      {
         return [];
      }

      var resolvedDirectGrants = new BitMask512Spec[rawRoles.Count];
      var resolvedRoleMasks = new BitMask512Spec[rawRoles.Count];
      var resolvedRoleDenies = new BitMask512Spec[rawRoles.Count];
      var visitState = new byte[rawRoles.Count];

      for (var i = 0; i < rawRoles.Count; i++)
      {
         if (!ComputeRoleMask(i, rawRoles, rawMembers, closures, directMasks, denyMasks, inheritIndices, resolvedDirectGrants, resolvedRoleMasks, resolvedRoleDenies, visitState, enumSymbol.Name, diagnostics))
         {
            hasError = true;
         }
      }

      if (hasError)
      {
         return [];
      }

      var results = new PermissionRoleSpec[rawRoles.Count];

      for (var i = 0; i < rawRoles.Count; i++)
      {
         var basePropId = "Role" + ToPascalIdentifier(rawRoles[i].Name);
         var propId = AllocateUniqueIdentifier(basePropId, usedStructIdentifiers);
         string? denyPropId = resolvedRoleDenies[i] != BitMask512Spec.Empty
            ? AllocateUniqueIdentifier(basePropId + "Denies", usedStructIdentifiers)
            : null;

         results[i] = new PermissionRoleSpec(
            rawRoles[i].Name,
            propId,
            denyPropId,
            rawRoles[i].Description,
            resolvedRoleMasks[i],
            resolvedDirectGrants[i].Except(resolvedRoleDenies[i]),
            resolvedRoleDenies[i]);
      }

      return results;
   }

   private static HashSet<string> CreateReservedStructIdentifiers(string maskTypeName, int bitWidth)
   {
      var set = new HashSet<string>(StringComparer.Ordinal)
      {
         maskTypeName,
         "_mask",
         "s_allMask",
         "ValidateDefinedBits",
         "Empty",
         "All",
         "BitCapacity",
         "IsEmpty",
         "Count",
         "ToUnderlyingMask",
         "FromUnderlyingMask",
         "From",
         "Has",
         "With",
         "Without",
         "HasBit",
         "WithBit",
         "WithoutBit",
         "HasAll",
         "HasAny",
         "HasNone",
         "Union",
         "Intersect",
         "Except",
         "SymmetricExcept",
         "ExpandImplications",
         "TryParseScope",
         "TryParseScopes",
         "TryGetRole",
         "TryGetRoleDirect",
         "TryGetRoleDenies",
         "TryFormatScopes",
         "ToScopeString",
         "AppendScopeSegment",
         "TryGetBitIndex",
         "GetScopeName",
         "TryFormatCompact",
         "ToCompactString",
         "TryParseCompact",
         "TryFormat",
         "ToString",
         "Parse",
         "TryParse",
         "Equals",
         "GetHashCode",
         "GetType",
         "Finalize",
         "MemberwiseClone",
         "ReferenceEquals"
      };

      if (bitWidth == 512)
      {
         set.Add("ToFlags256Pair");
         set.Add("FromFlags256Pair");
         set.Add("LowMask");
         set.Add("HighMask");
      }
      else if (bitWidth == 256)
      {
         set.Add("ToFlags256");
         set.Add("FromFlags256");
      }
      else
      {
         set.Add("ToFlags128");
         set.Add("FromFlags128");
      }

      return set;
   }

   private static string EscapeKeyword(string identifier)
      => SyntaxFacts.GetKeywordKind(identifier) != SyntaxKind.None
         ? "@" + identifier
         : identifier;

   private static string AllocateMemberPropertyIdentifier(string memberName, HashSet<string> usedIdentifiers)
   {
      if (usedIdentifiers.Add(memberName))
      {
         return EscapeKeyword(memberName);
      }

      return AllocateUniqueIdentifier("Permission" + memberName, usedIdentifiers);
   }

   private static string AllocateUniqueIdentifier(string baseIdentifier, HashSet<string> usedIdentifiers)
   {
      if (usedIdentifiers.Add(baseIdentifier))
      {
         return EscapeKeyword(baseIdentifier);
      }

      var suffix = 2;

      while (true)
      {
         var candidate = baseIdentifier + suffix.ToString(CultureInfo.InvariantCulture);

         if (usedIdentifiers.Add(candidate))
         {
            return candidate;
         }

         suffix++;
      }
   }

   private static bool ComputeRoleMask(
      int index,
      List<RawRoleEntry> roles,
      List<RawMemberEntry> rawMembers,
      BitMask512Spec[] closures,
      BitMask512Spec[] directMasks,
      BitMask512Spec[] denyMasks,
      int[][] inheritIndices,
      BitMask512Spec[] resolvedDirectGrants,
      BitMask512Spec[] resolvedMasks,
      BitMask512Spec[] resolvedDenies,
      byte[] visitState,
      string enumName,
      DiagnosticBuilder<PermissionSetSpec> diagnostics)
   {
      if (visitState[index] == 2)
      {
         return true;
      }

      if (visitState[index] == 1)
      {
         diagnostics.Add(
            CircularReferenceDetected.Id,
            roles[index].Location,
            "role inheritance",
            roles[index].Name,
            enumName);
         return false;
      }

      visitState[index] = 1;
      var combinedDirect = directMasks[index];
      var effectiveDeny = denyMasks[index];
      var parents = inheritIndices[index];

      for (var i = 0; i < parents.Length; i++)
      {
         var parent = parents[i];

         if (!ComputeRoleMask(parent, roles, rawMembers, closures, directMasks, denyMasks, inheritIndices, resolvedDirectGrants, resolvedMasks, resolvedDenies, visitState, enumName, diagnostics))
         {
            return false;
         }

         combinedDirect = combinedDirect.Union(resolvedDirectGrants[parent]);
         effectiveDeny = effectiveDeny.Union(resolvedDenies[parent]);
      }

      var unDeniedDirect = combinedDirect.Except(effectiveDeny);
      var expanded = unDeniedDirect;

      for (var i = 0; i < rawMembers.Count; i++)
      {
         if (unDeniedDirect.HasBit(rawMembers[i].BitIndex))
         {
            expanded = expanded.Union(closures[i]);
         }
      }

      resolvedDirectGrants[index] = combinedDirect;
      resolvedDenies[index] = effectiveDeny;
      resolvedMasks[index] = expanded.Except(effectiveDeny);
      visitState[index] = 2;
      return true;
   }

   private static bool TryResolvePermissionToken(
      string token,
      List<RawMemberEntry> rawMembers,
      BitMask512Spec[] closures,
      Dictionary<string, int> memberNameToIndex,
      Dictionary<string, int> scopeToMember,
      Dictionary<string, WildcardBucket> wildcardBuckets,
      BitMask512Spec allMask,
      bool expandImplications,
      out BitMask512Spec mask,
      out string? singleDeprecatedName)
   {
      singleDeprecatedName = null;

      if (string.Equals(token, "*", StringComparison.Ordinal))
      {
         mask = allMask;
         return true;
      }

      if (TryResolveSingleMemberIndex(token, memberNameToIndex, scopeToMember, out var memberIndex))
      {
         mask = expandImplications
            ? closures[memberIndex]
            : BitMask512Spec.FromBit(rawMembers[memberIndex].BitIndex);

         if (rawMembers[memberIndex].IsDeprecated)
         {
            singleDeprecatedName = rawMembers[memberIndex].MemberName;
         }

         return true;
      }

      if (wildcardBuckets.TryGetValue(token, out var wcBucket))
      {
         wcBucket.Patterns.Add(token);
         var wcMask = wcBucket.Mask;

         if (!expandImplications)
         {
            mask = wcMask;
            return true;
         }

         var expanded = wcMask;

         for (var i = 0; i < rawMembers.Count; i++)
         {
            if (wcMask.HasBit(rawMembers[i].BitIndex))
            {
               expanded = expanded.Union(closures[i]);
            }
         }

         mask = expanded;
         return true;
      }

      mask = BitMask512Spec.Empty;
      return false;
   }

   private sealed class WildcardBucket
   {
      public BitMask512Spec Mask { get; set; }

      public HashSet<string> Patterns { get; }

      public WildcardBucket(BitMask512Spec mask, string initialPattern)
      {
         Mask = mask;
         Patterns = new HashSet<string>(StringComparer.Ordinal) { initialPattern };
      }
   }

   private static bool TryResolveSingleMemberIndex(
      string token,
      Dictionary<string, int> memberNameToIndex,
      Dictionary<string, int> scopeToMember,
      out int index)
   {
      if (memberNameToIndex.TryGetValue(token, out index))
      {
         return true;
      }

      if (scopeToMember.TryGetValue(token, out index))
      {
         return true;
      }

      return false;
   }

   private static AttributeData? FindAttribute(
      System.Collections.Immutable.ImmutableArray<AttributeData> attributes,
      string metadataName)
   {
      for (var i = 0; i < attributes.Length; i++)
      {
         if (IsAttribute(attributes[i], metadataName))
         {
            return attributes[i];
         }
      }

      return null;
   }

   private static string[] ExtractStringArray(TypedConstant constant)
   {
      if (constant.Kind != TypedConstantKind.Array || constant.IsNull || constant.Values.Length == 0)
      {
         return [];
      }

      var result = new string[constant.Values.Length];

      for (var i = 0; i < constant.Values.Length; i++)
      {
         result[i] = constant.Values[i].Value is string s ? s.Trim() : string.Empty;
      }

      return result;
   }

   private static string FormatConstantValue(object? constantValue)
      => constantValue is ulong ul
         ? ul.ToString(CultureInfo.InvariantCulture)
         : ConvertToInt64(constantValue).ToString(CultureInfo.InvariantCulture);

   private static string BuildDefaultBaseName(INamedTypeSymbol enumSymbol)
   {
      if (enumSymbol.ContainingType is null)
      {
         return enumSymbol.Name;
      }

      var containers = new List<string>(2);
      var container = enumSymbol.ContainingType;

      while (container is not null)
      {
         containers.Add(container.Name);
         container = container.ContainingType;
      }

      var sb = new StringBuilder();

      for (var i = containers.Count - 1; i >= 0; i--)
      {
         sb.Append(containers[i]);
      }

      sb.Append(enumSymbol.Name);
      return sb.ToString();
   }

   private static string DeriveCompanionBaseName(string maskTypeName)
      => maskTypeName.Length > 4 && maskTypeName.EndsWith("Mask", StringComparison.Ordinal)
         ? maskTypeName.Substring(0, maskTypeName.Length - 4)
         : maskTypeName;

   private static bool IsValidMaskTypeName(string typeName)
      => SyntaxFacts.IsValidIdentifier(typeName)
         && SyntaxFacts.GetKeywordKind(typeName) == SyntaxKind.None
         && SyntaxFacts.GetContextualKeywordKind(typeName) == SyntaxKind.None
         && !IsContextualTypeKeyword(typeName)
         && !IsReservedMaskStructMemberName(typeName);

   private static bool IsContextualTypeKeyword(string identifier)
      => identifier is "file" or "var" or "nint" or "nuint" or "scoped" or "dynamic" or "notnull" or "unmanaged" or "extension" or "record" or "partial" or "required";

   private static bool IsReservedMaskStructMemberName(string identifier)
      => identifier is "_mask"
         or "s_allMask"
         or "ValidateDefinedBits"
         or "Empty"
         or "All"
         or "BitCapacity"
         or "IsEmpty"
         or "Count"
         or "LowMask"
         or "HighMask"
         or "ToFlags256Pair"
         or "FromFlags256Pair"
         or "ToFlags256"
         or "FromFlags256"
         or "ToFlags128"
         or "FromFlags128"
         or "ToUnderlyingMask"
         or "FromUnderlyingMask"
         or "From"
         or "Has"
         or "With"
         or "Without"
         or "HasBit"
         or "WithBit"
         or "WithoutBit"
         or "HasAll"
         or "HasAny"
         or "HasNone"
         or "Union"
         or "Intersect"
         or "Except"
         or "SymmetricExcept"
         or "ExpandImplications"
         or "TryParseScope"
         or "TryParseScopes"
         or "TryGetRole"
         or "TryGetRoleDirect"
         or "TryGetRoleDenies"
         or "TryFormatScopes"
         or "ToScopeString"
         or "AppendScopeSegment"
         or "TryGetBitIndex"
         or "GetScopeName"
         or "TryFormatCompact"
         or "ToCompactString"
         or "TryParseCompact"
         or "TryFormat"
         or "ToString"
         or "Parse"
         or "TryParse"
         or "Equals"
         or "GetHashCode"
         or "GetType"
         or "Finalize"
         or "MemberwiseClone"
         or "ReferenceEquals";

   private static bool HasTypeNameCollision(
      INamedTypeSymbol enumSymbol,
      string maskTypeName,
      string catalogTypeName,
      string extensionsTypeName,
      string converterTypeName,
      bool generateCatalog,
      bool generateJsonConverter)
   {
      if ((generateCatalog && string.Equals(maskTypeName, catalogTypeName, StringComparison.Ordinal))
         || string.Equals(maskTypeName, extensionsTypeName, StringComparison.Ordinal)
         || (generateJsonConverter && string.Equals(maskTypeName, converterTypeName, StringComparison.Ordinal))
         || (generateCatalog && string.Equals(catalogTypeName, extensionsTypeName, StringComparison.Ordinal))
         || (generateCatalog && generateJsonConverter && string.Equals(catalogTypeName, converterTypeName, StringComparison.Ordinal))
         || (generateJsonConverter && string.Equals(extensionsTypeName, converterTypeName, StringComparison.Ordinal)))
      {
         return true;
      }

      if (enumSymbol.ContainingType is null)
      {
         return MatchesAnyGeneratedTypeName(
            enumSymbol.Name,
            maskTypeName,
            catalogTypeName,
            extensionsTypeName,
            converterTypeName,
            generateCatalog,
            generateJsonConverter);
      }

      var container = enumSymbol.ContainingType;

      while (container is not null)
      {
         if (MatchesAnyGeneratedTypeName(
            container.Name,
            maskTypeName,
            catalogTypeName,
            extensionsTypeName,
            converterTypeName,
            generateCatalog,
            generateJsonConverter))
         {
            return true;
         }

         container = container.ContainingType;
      }

      return false;
   }

   private static bool MatchesAnyGeneratedTypeName(
      string existingName,
      string maskTypeName,
      string catalogTypeName,
      string extensionsTypeName,
      string converterTypeName,
      bool generateCatalog,
      bool generateJsonConverter)
      => string.Equals(existingName, maskTypeName, StringComparison.Ordinal)
         || string.Equals(existingName, extensionsTypeName, StringComparison.Ordinal)
         || (generateCatalog && string.Equals(existingName, catalogTypeName, StringComparison.Ordinal))
         || (generateJsonConverter && string.Equals(existingName, converterTypeName, StringComparison.Ordinal));

   private static long ConvertToInt64(object? constantValue)
      => constantValue switch
      {
         byte b => b,
         sbyte sb => sb,
         short s => s,
         ushort us => us,
         int i => i,
         uint ui => ui,
         long l => l,
         ulong ul => ul > long.MaxValue ? long.MaxValue : (long)ul,
         _ => -1L
      };

   private static ulong ConvertToRawUInt64(object? constantValue)
      => constantValue switch
      {
         byte b => b,
         sbyte sb => unchecked((ulong)sb),
         short s => unchecked((ulong)s),
         ushort us => us,
         int i => unchecked((ulong)i),
         uint ui => ui,
         long l => unchecked((ulong)l),
         ulong ul => ul,
         _ => 0UL
      };

   private static string DeriveDefaultScopeName(string memberName)
   {
      var sb = new StringBuilder(memberName.Length + 6);

      for (var i = 0; i < memberName.Length; i++)
      {
         var ch = memberName[i];

         if (ch == '_')
         {
            if (sb.Length > 0 && sb[sb.Length - 1] != ':')
            {
               sb.Append(':');
            }

            continue;
         }

         if (char.IsUpper(ch))
         {
            if (i > 0 && sb.Length > 0 && sb[sb.Length - 1] != ':')
            {
               var prev = memberName[i - 1];
               var nextIsLower = i + 1 < memberName.Length && char.IsLower(memberName[i + 1]);

               if (char.IsLower(prev) || char.IsDigit(prev) || (char.IsUpper(prev) && nextIsLower))
               {
                  sb.Append(':');
               }
            }

            sb.Append(char.ToLowerInvariant(ch));
         }
         else
         {
            sb.Append(ch);
         }
      }

      while (sb.Length > 0 && sb[sb.Length - 1] == ':')
      {
         sb.Length--;
      }

      return sb.ToString();
   }

   private static bool IsValidScopeName(string scopeName)
   {
      if (string.IsNullOrEmpty(scopeName) || scopeName[0] == ':' || scopeName[scopeName.Length - 1] == ':')
      {
         return false;
      }

      var prevWasColon = false;

      for (var i = 0; i < scopeName.Length; i++)
      {
         var ch = scopeName[i];

         if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch == '*' || ch == ',' || ch == '"' || ch == '\\')
         {
            return false;
         }

         if (ch == ':')
         {
            if (prevWasColon)
            {
               return false;
            }

            prevWasColon = true;
         }
         else
         {
            prevWasColon = false;
         }
      }

      return true;
   }

   private static string ToPascalIdentifier(string raw)
   {
      var sb = new StringBuilder(raw.Length + 2);
      var capitalizeNext = true;

      for (var i = 0; i < raw.Length; i++)
      {
         var ch = raw[i];

         if (char.IsLetterOrDigit(ch))
         {
            if (sb.Length == 0 && char.IsDigit(ch))
            {
               sb.Append('_');
            }

            sb.Append(capitalizeNext ? char.ToUpperInvariant(ch) : ch);
            capitalizeNext = false;
         }
         else
         {
            capitalizeNext = true;
         }
      }

      return sb.Length == 0 ? "Unnamed" : sb.ToString();
   }

   private static string BuildHintFileName(INamedTypeSymbol enumSymbol, string maskTypeName)
   {
      var display = enumSymbol.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat)
         .Replace("global::", string.Empty);

      var sb = new StringBuilder(display.Length + maskTypeName.Length + 8);

      for (var i = 0; i < display.Length; i++)
      {
         var ch = display[i];
         sb.Append(char.IsLetterOrDigit(ch) || ch == '_' || ch == '.' ? ch : '_');
      }

      sb.Append('.');
      sb.Append(maskTypeName);
      sb.Append(".g.cs");
      return sb.ToString();
   }

   private readonly struct RawMemberEntry(
      int bitIndex,
      string memberName,
      string scopeName,
      string? category,
      string? description,
      bool isDeprecated,
      string[] implies,
      Location location)
   {
      public int BitIndex { get; } = bitIndex;

      public string MemberName { get; } = memberName;

      public string ScopeName { get; } = scopeName;

      public string? Category { get; } = category;

      public string? Description { get; } = description;

      public bool IsDeprecated { get; } = isDeprecated;

      public string[] Implies { get; } = implies;

      public Location Location { get; } = location;
   }

   private readonly struct RawRoleEntry(
      string name,
      string[] permissions,
      string[] inherits,
      string[] denies,
      string? description,
      Location location)
   {
      public string Name { get; } = name;

      public string[] Permissions { get; } = permissions;

      public string[] Inherits { get; } = inherits;

      public string[] Denies { get; } = denies;

      public string? Description { get; } = description;

      public Location Location { get; } = location;
   }
}
