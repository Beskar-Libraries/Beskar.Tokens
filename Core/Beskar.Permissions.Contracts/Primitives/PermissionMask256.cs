using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Memory.Flags;
using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions.Contracts.Primitives;

/// <summary>
/// Zero-allocation, 256-bit permission bitmask backed directly by <see cref="Flags256"/> for O(1) authorization checks.
/// </summary>
public readonly struct PermissionMask256 : IPermissionMask<PermissionMask256>
{
   private const string CompactPrefix = "m2.";
   private const int ByteLength = 32;
   private const int HexLength = 64;

   private readonly Flags256 _flags;

   /// <summary>Initializes a new <see cref="PermissionMask256"/> from an existing <see cref="Flags256"/> value.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256(Flags256 flags)
   {
      _flags = flags;
   }

   /// <summary>Initializes a new <see cref="PermissionMask256"/> from four raw 64-bit lanes.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256(ulong v0, ulong v1, ulong v2, ulong v3)
   {
      var flags = default(Flags256);
      flags.SetRawValues(v0, v1, v2, v3);
      _flags = flags;
   }

   /// <inheritdoc />
   public static PermissionMask256 Empty => default;

   /// <summary>Gets a mask with all 256 bits set.</summary>
   public static PermissionMask256 AllBits => new(ulong.MaxValue, ulong.MaxValue, ulong.MaxValue, ulong.MaxValue);

   /// <inheritdoc />
   public static int BitCapacity => 256;

   /// <summary>Gets lane 0 (bits 0..63).</summary>
   public ulong Lane0
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags[0].RawValue;
   }

   /// <summary>Gets lane 1 (bits 64..127).</summary>
   public ulong Lane1
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags[1].RawValue;
   }

   /// <summary>Gets lane 2 (bits 128..191).</summary>
   public ulong Lane2
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags[2].RawValue;
   }

   /// <summary>Gets lane 3 (bits 192..255).</summary>
   public ulong Lane3
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags[3].RawValue;
   }

   /// <inheritdoc />
   public bool IsEmpty
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => (_flags[0].RawValue | _flags[1].RawValue | _flags[2].RawValue | _flags[3].RawValue) == 0;
   }

   /// <inheritdoc />
   public int Count
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags.CountSetBits();
   }

   /// <summary>Returns the underlying <see cref="Flags256"/> storage value.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public Flags256 ToFlags256()
      => _flags;

   /// <summary>Creates a <see cref="PermissionMask256"/> from a <see cref="Flags256"/> value.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask256 FromFlags256(Flags256 flags)
      => new(flags);

   /// <summary>Creates a <see cref="PermissionMask256"/> with a single bit set.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask256 FromBit(int bitIndex)
   {
      if ((uint)bitIndex >= 256)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      var flags = default(Flags256);
      flags.Set(bitIndex, true);
      return new(flags);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasBit(int bitIndex)
      => (uint)bitIndex < 256 && _flags.Get(bitIndex);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256 WithBit(int bitIndex)
   {
      if ((uint)bitIndex >= 256)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      var copy = _flags;
      copy.Set(bitIndex, true);
      return new(copy);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256 WithoutBit(int bitIndex)
   {
      if ((uint)bitIndex >= 256)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      var copy = _flags;
      copy.Set(bitIndex, false);
      return new(copy);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasAll(PermissionMask256 required)
      => (_flags[0].RawValue & required._flags[0].RawValue) == required._flags[0].RawValue
         && (_flags[1].RawValue & required._flags[1].RawValue) == required._flags[1].RawValue
         && (_flags[2].RawValue & required._flags[2].RawValue) == required._flags[2].RawValue
         && (_flags[3].RawValue & required._flags[3].RawValue) == required._flags[3].RawValue;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasAny(PermissionMask256 required)
      => required.IsEmpty
         || ((_flags[0].RawValue & required._flags[0].RawValue)
            | (_flags[1].RawValue & required._flags[1].RawValue)
            | (_flags[2].RawValue & required._flags[2].RawValue)
            | (_flags[3].RawValue & required._flags[3].RawValue)) != 0;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasNone(PermissionMask256 forbidden)
      => ((_flags[0].RawValue & forbidden._flags[0].RawValue)
         | (_flags[1].RawValue & forbidden._flags[1].RawValue)
         | (_flags[2].RawValue & forbidden._flags[2].RawValue)
         | (_flags[3].RawValue & forbidden._flags[3].RawValue)) == 0;

   /// <summary>Returns <see langword="true"/> when every bit in this mask is also present in <paramref name="superset"/>.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool IsSubsetOf(PermissionMask256 superset)
      => superset.HasAll(this);

   /// <summary>Returns <see langword="true"/> when this mask and <paramref name="other"/> share at least one set bit.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool Overlaps(PermissionMask256 other)
      => ((_flags[0].RawValue & other._flags[0].RawValue)
         | (_flags[1].RawValue & other._flags[1].RawValue)
         | (_flags[2].RawValue & other._flags[2].RawValue)
         | (_flags[3].RawValue & other._flags[3].RawValue)) != 0;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256 Union(PermissionMask256 other)
      => new(
         _flags[0].RawValue | other._flags[0].RawValue,
         _flags[1].RawValue | other._flags[1].RawValue,
         _flags[2].RawValue | other._flags[2].RawValue,
         _flags[3].RawValue | other._flags[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256 Intersect(PermissionMask256 other)
      => new(
         _flags[0].RawValue & other._flags[0].RawValue,
         _flags[1].RawValue & other._flags[1].RawValue,
         _flags[2].RawValue & other._flags[2].RawValue,
         _flags[3].RawValue & other._flags[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256 Except(PermissionMask256 excluded)
      => new(
         _flags[0].RawValue & ~excluded._flags[0].RawValue,
         _flags[1].RawValue & ~excluded._flags[1].RawValue,
         _flags[2].RawValue & ~excluded._flags[2].RawValue,
         _flags[3].RawValue & ~excluded._flags[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask256 SymmetricExcept(PermissionMask256 other)
      => new(
         _flags[0].RawValue ^ other._flags[0].RawValue,
         _flags[1].RawValue ^ other._flags[1].RawValue,
         _flags[2].RawValue ^ other._flags[2].RawValue,
         _flags[3].RawValue ^ other._flags[3].RawValue);

   /// <summary>Writes the 32-byte little-endian binary representation into <paramref name="destination"/>.</summary>
   public bool TryWriteBytes(Span<byte> destination)
   {
      if (destination.Length < ByteLength)
      {
         return false;
      }

      BinaryPrimitives.WriteUInt64LittleEndian(destination[..8], _flags[0].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[8..16], _flags[1].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[16..24], _flags[2].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[24..32], _flags[3].RawValue);
      return true;
   }

   /// <summary>Reads a 32-byte little-endian binary representation into a <see cref="PermissionMask256"/>.</summary>
   public static bool TryReadBytes(ReadOnlySpan<byte> source, out PermissionMask256 mask)
   {
      if (source.Length != ByteLength)
      {
         mask = default;
         return false;
      }

      var v0 = BinaryPrimitives.ReadUInt64LittleEndian(source[..8]);
      var v1 = BinaryPrimitives.ReadUInt64LittleEndian(source[8..16]);
      var v2 = BinaryPrimitives.ReadUInt64LittleEndian(source[16..24]);
      var v3 = BinaryPrimitives.ReadUInt64LittleEndian(source[24..32]);
      mask = new(v0, v1, v2, v3);
      return true;
   }

   /// <inheritdoc />
   public bool TryFormatCompact(Span<char> destination, out int charsWritten)
   {
      Span<byte> bytes = stackalloc byte[ByteLength];
      BinaryPrimitives.WriteUInt64LittleEndian(bytes[..8], _flags[0].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..16], _flags[1].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(bytes[16..24], _flags[2].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(bytes[24..32], _flags[3].RawValue);

      var significantLen = ByteLength;

      while (significantLen > 0 && bytes[significantLen - 1] == 0)
      {
         significantLen--;
      }

      var encodedLen = significantLen == 0 ? 0 : Base64Url.GetEncodedLength(significantLen);
      var requiredLen = CompactPrefix.Length + encodedLen;

      if (destination.Length < requiredLen)
      {
         charsWritten = 0;
         return false;
      }

      CompactPrefix.AsSpan().CopyTo(destination);

      if (significantLen > 0)
      {
         Base64Url.EncodeToChars(bytes[..significantLen], destination[CompactPrefix.Length..]);
      }

      charsWritten = requiredLen;
      return true;
   }

   /// <inheritdoc />
   public string ToCompactString()
   {
      Span<char> buf = stackalloc char[CompactPrefix.Length + 44];
      TryFormatCompact(buf, out var written);
      return new string(buf[..written]);
   }

   /// <inheritdoc />
   public static bool TryParseCompact(ReadOnlySpan<char> input, out PermissionMask256 result)
   {
      result = default;

      if (!input.StartsWith(CompactPrefix.AsSpan(), StringComparison.Ordinal))
      {
         return false;
      }

      var payload = input[CompactPrefix.Length..];

      if (payload.IsEmpty)
      {
         return true;
      }

      if (payload.Length > 43)
      {
         return false;
      }

      Span<byte> decoded = stackalloc byte[ByteLength];
      decoded.Clear();

      if (Base64Url.DecodeFromChars(payload, decoded, out var consumed, out var bytesWritten) != OperationStatus.Done
         || consumed != payload.Length
         || bytesWritten == 0
         || bytesWritten > ByteLength
         || decoded[bytesWritten - 1] == 0)
      {
         return false;
      }

      Span<char> canonical = stackalloc char[44];
      var canonicalLen = Base64Url.EncodeToChars(decoded[..bytesWritten], canonical);

      if (!canonical[..canonicalLen].SequenceEqual(payload))
      {
         return false;
      }

      var v0 = BinaryPrimitives.ReadUInt64LittleEndian(decoded[..8]);
      var v1 = BinaryPrimitives.ReadUInt64LittleEndian(decoded[8..16]);
      var v2 = BinaryPrimitives.ReadUInt64LittleEndian(decoded[16..24]);
      var v3 = BinaryPrimitives.ReadUInt64LittleEndian(decoded[24..32]);
      result = new(v0, v1, v2, v3);
      return true;
   }

   /// <inheritdoc />
   public bool TryFormat(
      Span<char> destination,
      out int charsWritten,
      ReadOnlySpan<char> format = default,
      IFormatProvider? provider = null)
   {
      if (format.Length == 1 && (format[0] == 'c' || format[0] == 'C'))
      {
         return TryFormatCompact(destination, out charsWritten);
      }

      if (destination.Length < HexLength)
      {
         charsWritten = 0;
         return false;
      }

      var hexFormat = format.Length == 1 && format[0] == 'X' ? "X16" : "x16";

      if (!_flags[3].RawValue.TryFormat(destination[..16], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_flags[2].RawValue.TryFormat(destination[16..32], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_flags[1].RawValue.TryFormat(destination[32..48], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_flags[0].RawValue.TryFormat(destination[48..64], out _, hexFormat, CultureInfo.InvariantCulture))
      {
         charsWritten = 0;
         return false;
      }

      charsWritten = HexLength;
      return true;
   }

   /// <inheritdoc />
   public string ToString(string? format, IFormatProvider? formatProvider)
   {
      Span<char> buf = stackalloc char[HexLength];
      TryFormat(buf, out var written, format.AsSpan(), formatProvider ?? CultureInfo.InvariantCulture);
      return new string(buf[..written]);
   }

   /// <inheritdoc />
   public override string ToString()
      => ToString("x", CultureInfo.InvariantCulture);

   /// <inheritdoc />
   public static PermissionMask256 Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);
      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out PermissionMask256 result)
      => TryParse(s.AsSpan(), provider, out result);

   /// <inheritdoc />
   public static PermissionMask256 Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      if (!TryParse(s, provider, out var result))
      {
         throw new FormatException("Input is not a valid PermissionMask256 representation.");
      }

      return result;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out PermissionMask256 result)
   {
      result = default;

      if (s.StartsWith(CompactPrefix.AsSpan(), StringComparison.Ordinal))
      {
         return TryParseCompact(s, out result);
      }

      if (s.Length != HexLength)
      {
         return false;
      }

      if (!ulong.TryParse(s[..16], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v3)
         || !ulong.TryParse(s[16..32], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v2)
         || !ulong.TryParse(s[32..48], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v1)
         || !ulong.TryParse(s[48..64], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v0))
      {
         return false;
      }

      result = new(v0, v1, v2, v3);
      return true;
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool Equals(PermissionMask256 other)
      => _flags.Equals(other._flags);

   /// <inheritdoc />
   public override bool Equals(object? obj)
      => obj is PermissionMask256 other && Equals(other);

   /// <inheritdoc />
   public override int GetHashCode()
      => _flags.GetHashCode();

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask256 operator |(PermissionMask256 left, PermissionMask256 right)
      => left.Union(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask256 operator &(PermissionMask256 left, PermissionMask256 right)
      => left.Intersect(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask256 operator ^(PermissionMask256 left, PermissionMask256 right)
      => left.SymmetricExcept(right);

   /// <summary>Inverts all 256 bits of the mask.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask256 operator ~(PermissionMask256 mask)
      => new(
         ~mask._flags[0].RawValue,
         ~mask._flags[1].RawValue,
         ~mask._flags[2].RawValue,
         ~mask._flags[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static bool operator ==(PermissionMask256 left, PermissionMask256 right)
      => left.Equals(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static bool operator !=(PermissionMask256 left, PermissionMask256 right)
      => !left.Equals(right);
}
