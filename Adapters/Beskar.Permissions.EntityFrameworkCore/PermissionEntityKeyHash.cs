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

   internal static string NormalizeRoleNameOrdinalIgnoreCase(string value)
   {
      var span = value.AsSpan();
      var changed = false;

      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (NormalizeCharOrdinalIgnoreCase(ch) != ch)
         {
            changed = true;
            break;
         }
      }

      if (!changed)
      {
         return value;
      }

      return string.Create(span.Length, value, static (dest, src) =>
      {
         for (var i = 0; i < src.Length; i++)
         {
            dest[i] = NormalizeCharOrdinalIgnoreCase(src[i]);
         }
      });
   }

   private static char NormalizeCharOrdinalIgnoreCase(char ch)
   {
      if ((uint)(ch - 'a') <= ('z' - 'a'))
      {
         return (char)(ch - 32);
      }

      if (ch < 0x80)
      {
         return ch;
      }

      var upper = char.ToUpperInvariant(ch);

      if (upper == ch)
      {
         return ch;
      }

      ReadOnlySpan<char> original = [ch];
      ReadOnlySpan<char> candidate = [upper];
      return original.Equals(candidate, StringComparison.OrdinalIgnoreCase) ? upper : ch;
   }

   private static string Compute(byte tag, bool hasKind, byte kind, params ReadOnlySpan<string> parts)
   {
      var totalLen = 1 + (hasKind ? 1 : 0);

      for (var i = 0; i < parts.Length; i++)
      {
         totalLen += 4 + Encoding.UTF8.GetByteCount(parts[i]);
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
            var byteLen = Encoding.UTF8.GetByteCount(part);
            BinaryPrimitives.WriteInt32BigEndian(buffer.Slice(offset, 4), byteLen);
            offset += 4;

            if (byteLen > 0)
            {
               offset += Encoding.UTF8.GetBytes(part.AsSpan(), buffer.Slice(offset, byteLen));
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
