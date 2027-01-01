using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Beskar.Permissions.EntityFrameworkCore;

/// <summary>
/// Computes deterministic 64-character lowercase SHA-256 ordinal primary key hashes for Beskar EF Core permission entities,
/// guaranteeing SQL Server 900-byte clustered primary key compliance and case-sensitive isolation across case-insensitive collations.
/// </summary>
public static class PermissionEntityKeyHash
{
   private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
   private static readonly Lazy<Dictionary<int, int>> LazyOrdinalIgnoreCaseFallback = new(BuildOrdinalIgnoreCaseFallbackMap);

   private const byte RoleTag = 1;
   private const byte GroupTag = 2;
   private const byte GroupMemberTag = 3;
   private const byte RoleAssignmentTag = 4;
   private const byte OverrideTag = 5;
   private const byte MfaElevationTag = 6;

   /// <summary>Computes the primary key hash for a <c>PermissionRoleEntity</c>.</summary>
   public static string ForRole(string permissionSet, string tenantId, string normalizedRoleName)
   {
      ArgumentNullException.ThrowIfNull(permissionSet);
      ArgumentNullException.ThrowIfNull(tenantId);
      ArgumentNullException.ThrowIfNull(normalizedRoleName);

      return Compute(RoleTag, hasKind: false, kind: 0, permissionSet, tenantId, normalizedRoleName);
   }

   /// <summary>Computes the primary key hash for a <c>PermissionGroupEntity</c>.</summary>
   public static string ForGroup(string tenantId, string groupId)
   {
      ArgumentNullException.ThrowIfNull(tenantId);
      ArgumentNullException.ThrowIfNull(groupId);

      return Compute(GroupTag, hasKind: false, kind: 0, tenantId, groupId);
   }

   /// <summary>Computes the primary key hash for a <c>PermissionGroupMemberEntity</c>.</summary>
   public static string ForGroupMember(string tenantId, string groupId, string subjectId)
   {
      ArgumentNullException.ThrowIfNull(tenantId);
      ArgumentNullException.ThrowIfNull(groupId);
      ArgumentNullException.ThrowIfNull(subjectId);

      return Compute(GroupMemberTag, hasKind: false, kind: 0, tenantId, groupId, subjectId);
   }

   /// <summary>Computes the primary key hash for a <c>PermissionRoleAssignmentEntity</c>.</summary>
   public static string ForRoleAssignment(
      string tenantId,
      byte principalKind,
      string principalId,
      string scopeKey,
      string normalizedRoleName)
   {
      ArgumentNullException.ThrowIfNull(tenantId);
      ArgumentNullException.ThrowIfNull(principalId);
      ArgumentNullException.ThrowIfNull(scopeKey);
      ArgumentNullException.ThrowIfNull(normalizedRoleName);

      return Compute(RoleAssignmentTag, hasKind: true, kind: principalKind, tenantId, principalId, scopeKey, normalizedRoleName);
   }

   /// <summary>Computes the primary key hash for a <c>PermissionOverrideEntity</c>.</summary>
   public static string ForOverride(
      string permissionSet,
      string tenantId,
      byte principalKind,
      string principalId,
      string scopeKey)
   {
      ArgumentNullException.ThrowIfNull(permissionSet);
      ArgumentNullException.ThrowIfNull(tenantId);
      ArgumentNullException.ThrowIfNull(principalId);
      ArgumentNullException.ThrowIfNull(scopeKey);

      return Compute(OverrideTag, hasKind: true, kind: principalKind, permissionSet, tenantId, principalId, scopeKey);
   }

   /// <summary>Computes the primary key hash for an <c>MfaElevationEntity</c>.</summary>
   public static string ForMfaElevation(string tenantId, string subjectId, string sessionId, string scopeKey)
   {
      ArgumentNullException.ThrowIfNull(tenantId);
      ArgumentNullException.ThrowIfNull(subjectId);
      ArgumentNullException.ThrowIfNull(sessionId);
      ArgumentNullException.ThrowIfNull(scopeKey);

      return Compute(MfaElevationTag, hasKind: false, kind: 0, tenantId, subjectId, sessionId, scopeKey);
   }

   internal static bool HasUnpairedSurrogates(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (char.IsHighSurrogate(ch))
         {
            if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
            {
               return true;
            }

            i++;
         }
         else if (char.IsLowSurrogate(ch))
         {
            return true;
         }
      }

      return false;
   }

   internal static string ResolveDefaultPermissionSetName(Type maskType)
   {
      var fullName = maskType.FullName ?? maskType.Name;

      if (fullName.Length <= 128 && !HasUnpairedSurrogates(fullName.AsSpan()))
      {
         return fullName;
      }

      var suffixHash = Compute(RoleTag, hasKind: false, kind: 0, fullName)[..32];
      var prefixLen = Math.Min(95, fullName.Length);

      if (prefixLen > 0 && char.IsHighSurrogate(fullName[prefixLen - 1]))
      {
         prefixLen--;
      }

      return string.Concat(fullName.AsSpan(0, prefixLen), "#", suffixHash);
   }

   internal static string NormalizeRoleNameOrdinalIgnoreCase(string value)
   {
      var span = value.AsSpan();
      var changed = false;

      for (var i = 0; i < span.Length;)
      {
         var status = Rune.DecodeFromUtf16(span[i..], out var rune, out var charsConsumed);

         if (status == OperationStatus.Done)
         {
            var normalized = NormalizeRuneOrdinalIgnoreCase(rune);

            if (normalized != rune)
            {
               changed = true;
               break;
            }
         }

         i += Math.Max(1, charsConsumed);
      }

      if (!changed)
      {
         return value;
      }

      var sb = new StringBuilder(span.Length);
      Span<char> runeBuf = stackalloc char[2];

      for (var i = 0; i < span.Length;)
      {
         var status = Rune.DecodeFromUtf16(span[i..], out var rune, out var charsConsumed);

         if (status == OperationStatus.Done)
         {
            var normalized = NormalizeRuneOrdinalIgnoreCase(rune);
            var written = normalized.EncodeToUtf16(runeBuf);
            sb.Append(runeBuf[..written]);
         }
         else
         {
            sb.Append(span[i]);
            charsConsumed = 1;
         }

         i += Math.Max(1, charsConsumed);
      }

      return sb.ToString();
   }

   private static Rune NormalizeRuneOrdinalIgnoreCase(Rune rune)
   {
      var value = rune.Value;

      if ((uint)(value - 'a') <= ('z' - 'a'))
      {
         return new Rune(value - 32);
      }

      if (value < 0x80)
      {
         return rune;
      }

      var candidate = TryUpperInvariantOrdinalIgnoreCase(rune);

      if (LazyOrdinalIgnoreCaseFallback.Value.TryGetValue(candidate.Value, out var canonicalValue))
      {
         return new Rune(canonicalValue);
      }

      return candidate;
   }

   private static Rune TryUpperInvariantOrdinalIgnoreCase(Rune rune)
   {
      var upper = Rune.ToUpperInvariant(rune);

      if (upper == rune)
      {
         return rune;
      }

      Span<char> originalBuf = stackalloc char[2];
      Span<char> upperBuf = stackalloc char[2];
      var origLen = rune.EncodeToUtf16(originalBuf);
      var upperLen = upper.EncodeToUtf16(upperBuf);
      return originalBuf[..origLen].Equals(upperBuf[..upperLen], StringComparison.OrdinalIgnoreCase)
         ? upper
         : rune;
   }

   private static Dictionary<int, int> BuildOrdinalIgnoreCaseFallbackMap()
   {
      var classes = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);

      for (var cp = 0x80; cp <= 0x1FFFF; cp++)
      {
         if (cp is >= 0xD800 and <= 0xDFFF)
         {
            continue;
         }

         var text = new Rune(cp).ToString();

         if (!classes.TryGetValue(text, out var members))
         {
            members = new List<int>(1);
            classes[text] = members;
         }

         members.Add(cp);
      }

      var fallback = new Dictionary<int, int>();

      foreach (var members in classes.Values)
      {
         if (members.Count <= 1)
         {
            continue;
         }

         var canonical = int.MaxValue;
         var firstNorm = TryUpperInvariantOrdinalIgnoreCase(new Rune(members[0])).Value;
         var diverges = false;

         for (var i = 0; i < members.Count; i++)
         {
            var cp = members[i];

            if (cp < canonical)
            {
               canonical = cp;
            }

            if (TryUpperInvariantOrdinalIgnoreCase(new Rune(cp)).Value != firstNorm)
            {
               diverges = true;
            }
         }

         if (!diverges)
         {
            continue;
         }

         for (var i = 0; i < members.Count; i++)
         {
            var cp = members[i];
            var norm = TryUpperInvariantOrdinalIgnoreCase(new Rune(cp)).Value;

            if (norm != canonical)
            {
               fallback[norm] = canonical;
            }

            if (cp != canonical)
            {
               fallback[cp] = canonical;
            }
         }
      }

      return fallback;
   }

   private static string Compute(byte tag, bool hasKind, byte kind, params ReadOnlySpan<string> parts)
   {
      var totalLen = 1 + (hasKind ? 1 : 0);

      for (var i = 0; i < parts.Length; i++)
      {
         totalLen += 4 + StrictUtf8.GetByteCount(parts[i]);
      }

      byte[]? rented = null;
      var buffer = totalLen <= 512
         ? stackalloc byte[512]
         : (rented = ArrayPool<byte>.Shared.Rent(totalLen)).AsSpan(0, totalLen);

      Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];

      try
      {
         var offset = 0;
         buffer[offset++] = tag;

         if (hasKind)
         {
            buffer[offset++] = kind;
         }

         for (var i = 0; i < parts.Length; i++)
         {
            var part = parts[i];
            var byteLen = StrictUtf8.GetByteCount(part);
            BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(offset, 4), byteLen);
            offset += 4;

            if (byteLen > 0)
            {
               offset += StrictUtf8.GetBytes(part.AsSpan(), buffer.Slice(offset, byteLen));
            }
         }

         SHA256.HashData(buffer[..offset], hash);
         return Convert.ToHexStringLower(hash);
      }
      finally
      {
         if (rented is not null)
         {
            ArrayPool<byte>.Shared.Return(rented);
         }
      }
   }
}
