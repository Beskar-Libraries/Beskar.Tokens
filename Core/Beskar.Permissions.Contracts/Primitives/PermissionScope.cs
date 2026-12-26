using System.Globalization;

namespace Beskar.Permissions.Contracts.Primitives;

/// <summary>
/// Canonical, allocation-light hierarchical authorization scope (for example <c>Global</c>,
/// <c>org:acme</c>, <c>team:backend</c>, or <c>project:apollo</c>) used to bind roles, group memberships,
/// and runtime permission overrides to specific resources or organizational levels.
/// </summary>
public readonly record struct PermissionScope : IEquatable<PermissionScope>, ISpanParsable<PermissionScope>, ISpanFormattable
{
   private const int MaxScopeLength = 128;

   private readonly string? _value;

   private PermissionScope(string value)
   {
      _value = value;
   }

   /// <summary>Gets the global (tenant-wide / unscoped) authorization scope.</summary>
   public static PermissionScope Global => default;

   /// <summary>Gets the canonical string key of this scope (<see cref="string.Empty"/> when <see cref="IsGlobal"/> is <see langword="true"/>).</summary>
   public string Value => _value ?? string.Empty;

   /// <summary>Gets whether this scope represents the global (unscoped / tenant-wide) level.</summary>
   public bool IsGlobal => string.IsNullOrEmpty(_value);

   /// <summary>Gets the scope type segment before the first colon, or <see cref="string.Empty"/> for <see cref="Global"/>.</summary>
   public string ScopeType
   {
      get
      {
         var v = Value;
         var sep = v.IndexOf(':');
         return sep > 0 ? v[..sep] : string.Empty;
      }
   }

   /// <summary>Gets the scope resource identifier segment after the first colon, or <see cref="string.Empty"/> for <see cref="Global"/>.</summary>
   public string ScopeId
   {
      get
      {
         var v = Value;
         var sep = v.IndexOf(':');
         return sep > 0 ? v[(sep + 1)..] : string.Empty;
      }
   }

   /// <summary>Creates a canonical scope from <paramref name="scopeType"/> and <paramref name="scopeId"/> (for example <c>"project"</c> and <c>"apollo"</c>).</summary>
   public static PermissionScope For(string scopeType, string scopeId)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(scopeType);
      ArgumentException.ThrowIfNullOrWhiteSpace(scopeId);

      var typeSpan = scopeType.AsSpan().Trim();
      var idSpan = scopeId.AsSpan().Trim();

      if (!IsValidScopeType(typeSpan))
      {
         throw new ArgumentException("Scope type must contain only lowercase ASCII letters, digits, hyphens, or underscores.", nameof(scopeType));
      }

      if (!IsValidScopeId(idSpan))
      {
         throw new ArgumentException("Scope identifier must not be empty or contain whitespace or control characters.", nameof(scopeId));
      }

      var totalLen = typeSpan.Length + 1 + idSpan.Length;

      if (totalLen > MaxScopeLength)
      {
         throw new ArgumentException("Combined scope key exceeds 128 characters.", nameof(scopeId));
      }

      return new(string.Create(CultureInfo.InvariantCulture, $"{typeSpan}:{idSpan}"));
   }

   /// <summary>Creates an organization scope (<c>org:&lt;organizationId&gt;</c>).</summary>
   public static PermissionScope Organization(string organizationId)
      => For("org", organizationId);

   /// <summary>Creates a project scope (<c>project:&lt;projectId&gt;</c>).</summary>
   public static PermissionScope Project(string projectId)
      => For("project", projectId);

   /// <summary>Creates a team scope (<c>team:&lt;teamId&gt;</c>).</summary>
   public static PermissionScope Team(string teamId)
      => For("team", teamId);

   /// <summary>Parses a canonical scope key string (empty string parses as <see cref="Global"/>).</summary>
   public static PermissionScope Parse(string value)
      => Parse(value, CultureInfo.InvariantCulture);

   /// <inheritdoc />
   public static PermissionScope Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);
      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static PermissionScope Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      if (!TryParse(s, provider, out var scope))
      {
         throw new FormatException("Input is not a valid canonical PermissionScope key.");
      }

      return scope;
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out PermissionScope result)
   {
      if (s is null)
      {
         result = default;
         return false;
      }

      return TryParse(s.AsSpan(), provider, out result);
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out PermissionScope result)
      => TryParse(s, out result);

   /// <summary>Attempts to parse a canonical scope key span (empty span parses as <see cref="Global"/>).</summary>
   public static bool TryParse(ReadOnlySpan<char> value, out PermissionScope scope)
   {
      if (value.IsEmpty)
      {
         scope = Global;
         return true;
      }

      if (value.Length > MaxScopeLength)
      {
         scope = default;
         return false;
      }

      var sep = value.IndexOf(':');

      if (sep <= 0 || sep >= value.Length - 1)
      {
         scope = default;
         return false;
      }

      var typePart = value[..sep];
      var idPart = value[(sep + 1)..];

      if (!IsValidScopeType(typePart) || !IsValidScopeId(idPart))
      {
         scope = default;
         return false;
      }

      scope = new(new string(value));
      return true;
   }

   /// <summary>Builds a canonical parent-to-child scope hierarchy array starting with <see cref="Global"/>.</summary>
   public static PermissionScope[] Chain(params ReadOnlySpan<PermissionScope> scopes)
   {
      if (scopes.IsEmpty)
      {
         return [Global];
      }

      var count = 1;

      for (var i = 0; i < scopes.Length; i++)
      {
         var candidate = scopes[i];

         if (candidate.IsGlobal)
         {
            continue;
         }

         var duplicate = false;

         for (var j = 0; j < i; j++)
         {
            if (scopes[j].Equals(candidate))
            {
               duplicate = true;
               break;
            }
         }

         if (!duplicate)
         {
            count++;
         }
      }

      var result = new PermissionScope[count];
      result[0] = Global;
      var writeIdx = 1;

      for (var i = 0; i < scopes.Length; i++)
      {
         var candidate = scopes[i];

         if (candidate.IsGlobal)
         {
            continue;
         }

         var duplicate = false;

         for (var j = 1; j < writeIdx; j++)
         {
            if (result[j].Equals(candidate))
            {
               duplicate = true;
               break;
            }
         }

         if (!duplicate)
         {
            result[writeIdx++] = candidate;
         }
      }

      return result;
   }

   /// <inheritdoc />
   public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format = default, IFormatProvider? provider = null)
   {
      var val = Value;

      if (destination.Length < val.Length)
      {
         charsWritten = 0;
         return false;
      }

      val.AsSpan().CopyTo(destination);
      charsWritten = val.Length;
      return true;
   }

   /// <inheritdoc />
   public string ToString(string? format, IFormatProvider? formatProvider)
      => Value;

   /// <inheritdoc />
   public bool Equals(PermissionScope other)
      => string.Equals(Value, other.Value, StringComparison.Ordinal);

   /// <inheritdoc />
   public override int GetHashCode()
      => StringComparer.Ordinal.GetHashCode(Value);

   /// <inheritdoc />
   public override string ToString()
      => Value;

   private static bool IsValidScopeType(ReadOnlySpan<char> span)
   {
      if (span.IsEmpty || span.Length > 32)
      {
         return false;
      }

      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];
         var valid = (uint)(ch - 'a') <= 25u || (uint)(ch - '0') <= 9u || ch == '-' || ch == '_';

         if (!valid)
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsValidScopeId(ReadOnlySpan<char> span)
   {
      if (span.IsEmpty)
      {
         return false;
      }

      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (char.IsWhiteSpace(ch) || char.IsControl(ch))
         {
            return false;
         }

         if (char.IsHighSurrogate(ch))
         {
            if (i + 1 >= span.Length || !char.IsLowSurrogate(span[i + 1]))
            {
               return false;
            }

            i++;
         }
         else if (char.IsLowSurrogate(ch))
         {
            return false;
         }
      }

      return true;
   }
}
