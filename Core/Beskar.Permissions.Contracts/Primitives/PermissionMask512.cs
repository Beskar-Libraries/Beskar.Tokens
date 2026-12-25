using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Memory.Flags;
using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions.Contracts.Primitives;

/// <summary>
/// Zero-allocation, 512-bit (64-byte cache-line-sized) permission bitmask composed of a low and high
/// <see cref="Flags256"/> pair for O(1) authorization checks up to 512 permissions.
/// </summary>
public readonly struct PermissionMask512 : IPermissionMask<PermissionMask512>
{
   private const string CompactPrefix = "m3.";
   private const int ByteLength = 64;
   private const int HexLength = 128;

   private readonly Flags256 _low;
   private readonly Flags256 _high;

   /// <summary>Initializes a new <see cref="PermissionMask512"/> from low (bits 0..255) and high (bits 256..511) <see cref="Flags256"/> halves.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512(Flags256 low, Flags256 high)
   {
      _low = low;
      _high = high;
   }

   /// <summary>Initializes a new <see cref="PermissionMask512"/> from low and high <see cref="PermissionMask256"/> halves.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512(PermissionMask256 low, PermissionMask256 high)
   {
      _low = low.ToFlags256();
      _high = high.ToFlags256();
   }

   /// <summary>Initializes a new <see cref="PermissionMask512"/> from eight raw 64-bit lanes.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512(ulong v0, ulong v1, ulong v2, ulong v3, ulong v4, ulong v5, ulong v6, ulong v7)
   {
      var low = default(Flags256);
      low.SetRawValues(v0, v1, v2, v3);
      var high = default(Flags256);
      high.SetRawValues(v4, v5, v6, v7);
      _low = low;
      _high = high;
   }

   /// <inheritdoc />
   public static PermissionMask512 Empty => default;

   /// <summary>Gets a mask with all 512 bits set.</summary>
   public static PermissionMask512 AllBits => new(
      ulong.MaxValue, ulong.MaxValue, ulong.MaxValue, ulong.MaxValue,
      ulong.MaxValue, ulong.MaxValue, ulong.MaxValue, ulong.MaxValue);

   /// <inheritdoc />
   public static int BitCapacity => 512;

   /// <summary>Gets the lower 256-bit half (bits 0..255).</summary>
   public Flags256 Low256
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _low;
   }

   /// <summary>Gets the upper 256-bit half (bits 256..511).</summary>
   public Flags256 High256
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _high;
   }

   /// <summary>Gets the lower 256-bit mask (bits 0..255).</summary>
   public PermissionMask256 LowMask
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => new(_low);
   }

   /// <summary>Gets the upper 256-bit mask (bits 256..511).</summary>
   public PermissionMask256 HighMask
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => new(_high);
   }

   /// <summary>Gets lane 0 (bits 0..63).</summary>
   public ulong Lane0
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _low[0].RawValue;
   }

   /// <summary>Gets lane 1 (bits 64..127).</summary>
   public ulong Lane1
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _low[1].RawValue;
   }

   /// <summary>Gets lane 2 (bits 128..191).</summary>
   public ulong Lane2
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _low[2].RawValue;
   }

   /// <summary>Gets lane 3 (bits 192..255).</summary>
   public ulong Lane3
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _low[3].RawValue;
   }

   /// <summary>Gets lane 4 (bits 256..319).</summary>
   public ulong Lane4
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _high[0].RawValue;
   }

   /// <summary>Gets lane 5 (bits 320..383).</summary>
   public ulong Lane5
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _high[1].RawValue;
   }

   /// <summary>Gets lane 6 (bits 384..447).</summary>
   public ulong Lane6
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _high[2].RawValue;
   }

   /// <summary>Gets lane 7 (bits 448..511).</summary>
   public ulong Lane7
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _high[3].RawValue;
   }

   /// <inheritdoc />
   public bool IsEmpty
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => (_low[0].RawValue | _low[1].RawValue | _low[2].RawValue | _low[3].RawValue
         | _high[0].RawValue | _high[1].RawValue | _high[2].RawValue | _high[3].RawValue) == 0;
   }

   /// <inheritdoc />
   public int Count
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _low.CountSetBits() + _high.CountSetBits();
   }

   /// <summary>Returns the underlying low and high <see cref="Flags256"/> halves.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public (Flags256 Low, Flags256 High) ToFlags256Pair()
      => (_low, _high);

   /// <summary>Creates a <see cref="PermissionMask512"/> from low and high <see cref="Flags256"/> halves.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask512 FromFlags256Pair(Flags256 low, Flags256 high)
      => new(low, high);

   /// <summary>Creates a <see cref="PermissionMask512"/> with a single bit set.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask512 FromBit(int bitIndex)
   {
      if ((uint)bitIndex >= 512)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      if (bitIndex < 256)
      {
         var low = default(Flags256);
         low.Set(bitIndex, true);
         return new(low, default);
      }

      var high = default(Flags256);
      high.Set(bitIndex - 256, true);
      return new(default, high);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasBit(int bitIndex)
   {
      if ((uint)bitIndex >= 512)
      {
         return false;
      }

      return bitIndex < 256
         ? _low.Get(bitIndex)
         : _high.Get(bitIndex - 256);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512 WithBit(int bitIndex)
   {
      if ((uint)bitIndex >= 512)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      if (bitIndex < 256)
      {
         var low = _low;
         low.Set(bitIndex, true);
         return new(low, _high);
      }

      var high = _high;
      high.Set(bitIndex - 256, true);
      return new(_low, high);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512 WithoutBit(int bitIndex)
   {
      if ((uint)bitIndex >= 512)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      if (bitIndex < 256)
      {
         var low = _low;
         low.Set(bitIndex, false);
         return new(low, _high);
      }

      var high = _high;
      high.Set(bitIndex - 256, false);
      return new(_low, high);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasAll(PermissionMask512 required)
      => (_low[0].RawValue & required._low[0].RawValue) == required._low[0].RawValue
         && (_low[1].RawValue & required._low[1].RawValue) == required._low[1].RawValue
         && (_low[2].RawValue & required._low[2].RawValue) == required._low[2].RawValue
         && (_low[3].RawValue & required._low[3].RawValue) == required._low[3].RawValue
         && (_high[0].RawValue & required._high[0].RawValue) == required._high[0].RawValue
         && (_high[1].RawValue & required._high[1].RawValue) == required._high[1].RawValue
         && (_high[2].RawValue & required._high[2].RawValue) == required._high[2].RawValue
         && (_high[3].RawValue & required._high[3].RawValue) == required._high[3].RawValue;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasAny(PermissionMask512 required)
      => required.IsEmpty
         || ((_low[0].RawValue & required._low[0].RawValue)
            | (_low[1].RawValue & required._low[1].RawValue)
            | (_low[2].RawValue & required._low[2].RawValue)
            | (_low[3].RawValue & required._low[3].RawValue)
            | (_high[0].RawValue & required._high[0].RawValue)
            | (_high[1].RawValue & required._high[1].RawValue)
            | (_high[2].RawValue & required._high[2].RawValue)
            | (_high[3].RawValue & required._high[3].RawValue)) != 0;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasNone(PermissionMask512 forbidden)
      => ((_low[0].RawValue & forbidden._low[0].RawValue)
         | (_low[1].RawValue & forbidden._low[1].RawValue)
         | (_low[2].RawValue & forbidden._low[2].RawValue)
         | (_low[3].RawValue & forbidden._low[3].RawValue)
         | (_high[0].RawValue & forbidden._high[0].RawValue)
         | (_high[1].RawValue & forbidden._high[1].RawValue)
         | (_high[2].RawValue & forbidden._high[2].RawValue)
         | (_high[3].RawValue & forbidden._high[3].RawValue)) == 0;

   /// <summary>Returns <see langword="true"/> when every bit in this mask is also present in <paramref name="superset"/>.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool IsSubsetOf(PermissionMask512 superset)
      => superset.HasAll(this);

   /// <summary>Returns <see langword="true"/> when this mask and <paramref name="other"/> share at least one set bit.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool Overlaps(PermissionMask512 other)
      => ((_low[0].RawValue & other._low[0].RawValue)
         | (_low[1].RawValue & other._low[1].RawValue)
         | (_low[2].RawValue & other._low[2].RawValue)
         | (_low[3].RawValue & other._low[3].RawValue)
         | (_high[0].RawValue & other._high[0].RawValue)
         | (_high[1].RawValue & other._high[1].RawValue)
         | (_high[2].RawValue & other._high[2].RawValue)
         | (_high[3].RawValue & other._high[3].RawValue)) != 0;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512 Union(PermissionMask512 other)
      => new(
         _low[0].RawValue | other._low[0].RawValue,
         _low[1].RawValue | other._low[1].RawValue,
         _low[2].RawValue | other._low[2].RawValue,
         _low[3].RawValue | other._low[3].RawValue,
         _high[0].RawValue | other._high[0].RawValue,
         _high[1].RawValue | other._high[1].RawValue,
         _high[2].RawValue | other._high[2].RawValue,
         _high[3].RawValue | other._high[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512 Intersect(PermissionMask512 other)
      => new(
         _low[0].RawValue & other._low[0].RawValue,
         _low[1].RawValue & other._low[1].RawValue,
         _low[2].RawValue & other._low[2].RawValue,
         _low[3].RawValue & other._low[3].RawValue,
         _high[0].RawValue & other._high[0].RawValue,
         _high[1].RawValue & other._high[1].RawValue,
         _high[2].RawValue & other._high[2].RawValue,
         _high[3].RawValue & other._high[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512 Except(PermissionMask512 excluded)
      => new(
         _low[0].RawValue & ~excluded._low[0].RawValue,
         _low[1].RawValue & ~excluded._low[1].RawValue,
         _low[2].RawValue & ~excluded._low[2].RawValue,
         _low[3].RawValue & ~excluded._low[3].RawValue,
         _high[0].RawValue & ~excluded._high[0].RawValue,
         _high[1].RawValue & ~excluded._high[1].RawValue,
         _high[2].RawValue & ~excluded._high[2].RawValue,
         _high[3].RawValue & ~excluded._high[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask512 SymmetricExcept(PermissionMask512 other)
      => new(
         _low[0].RawValue ^ other._low[0].RawValue,
         _low[1].RawValue ^ other._low[1].RawValue,
         _low[2].RawValue ^ other._low[2].RawValue,
         _low[3].RawValue ^ other._low[3].RawValue,
         _high[0].RawValue ^ other._high[0].RawValue,
         _high[1].RawValue ^ other._high[1].RawValue,
         _high[2].RawValue ^ other._high[2].RawValue,
         _high[3].RawValue ^ other._high[3].RawValue);

   /// <summary>Writes the 64-byte little-endian binary representation into <paramref name="destination"/>.</summary>
   public bool TryWriteBytes(Span<byte> destination)
   {
      if (destination.Length < ByteLength)
      {
         return false;
      }

      BinaryPrimitives.WriteUInt64LittleEndian(destination[0..8], _low[0].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[8..16], _low[1].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[16..24], _low[2].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[24..32], _low[3].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[32..40], _high[0].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[40..48], _high[1].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[48..56], _high[2].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[56..64], _high[3].RawValue);
      return true;
   }

   /// <summary>Reads a 64-byte little-endian binary representation into a <see cref="PermissionMask512"/>.</summary>
   public static bool TryReadBytes(ReadOnlySpan<byte> source, out PermissionMask512 mask)
   {
      if (source.Length != ByteLength)
      {
         mask = default;
         return false;
      }

      var v0 = BinaryPrimitives.ReadUInt64LittleEndian(source[0..8]);
      var v1 = BinaryPrimitives.ReadUInt64LittleEndian(source[8..16]);
      var v2 = BinaryPrimitives.ReadUInt64LittleEndian(source[16..24]);
      var v3 = BinaryPrimitives.ReadUInt64LittleEndian(source[24..32]);
      var v4 = BinaryPrimitives.ReadUInt64LittleEndian(source[32..40]);
      var v5 = BinaryPrimitives.ReadUInt64LittleEndian(source[40..48]);
      var v6 = BinaryPrimitives.ReadUInt64LittleEndian(source[48..56]);
      var v7 = BinaryPrimitives.ReadUInt64LittleEndian(source[56..64]);
      mask = new(v0, v1, v2, v3, v4, v5, v6, v7);
      return true;
   }

   /// <inheritdoc />
   public bool TryFormatCompact(Span<char> destination, out int charsWritten)
   {
      Span<byte> bytes = stackalloc byte[ByteLength];
      TryWriteBytes(bytes);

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
      Span<char> buf = stackalloc char[CompactPrefix.Length + 88];
      TryFormatCompact(buf, out var written);
      return new string(buf[..written]);
   }

   /// <inheritdoc />
   public static bool TryParseCompact(ReadOnlySpan<char> input, out PermissionMask512 result)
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

      if (payload.Length > 86)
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

      Span<char> canonical = stackalloc char[88];
      var canonicalLen = Base64Url.EncodeToChars(decoded[..bytesWritten], canonical);

      if (!canonical[..canonicalLen].SequenceEqual(payload))
      {
         return false;
      }

      return TryReadBytes(decoded, out result);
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

      if (!_high[3].RawValue.TryFormat(destination[0..16], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_high[2].RawValue.TryFormat(destination[16..32], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_high[1].RawValue.TryFormat(destination[32..48], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_high[0].RawValue.TryFormat(destination[48..64], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_low[3].RawValue.TryFormat(destination[64..80], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_low[2].RawValue.TryFormat(destination[80..96], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_low[1].RawValue.TryFormat(destination[96..112], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_low[0].RawValue.TryFormat(destination[112..128], out _, hexFormat, CultureInfo.InvariantCulture))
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
   public static PermissionMask512 Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);
      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out PermissionMask512 result)
      => TryParse(s.AsSpan(), provider, out result);

   /// <inheritdoc />
   public static PermissionMask512 Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      if (!TryParse(s, provider, out var result))
      {
         throw new FormatException("Input is not a valid PermissionMask512 representation.");
      }

      return result;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out PermissionMask512 result)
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

      if (!ulong.TryParse(s[0..16], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v7)
         || !ulong.TryParse(s[16..32], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v6)
         || !ulong.TryParse(s[32..48], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v5)
         || !ulong.TryParse(s[48..64], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v4)
         || !ulong.TryParse(s[64..80], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v3)
         || !ulong.TryParse(s[80..96], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v2)
         || !ulong.TryParse(s[96..112], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v1)
         || !ulong.TryParse(s[112..128], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var v0))
      {
         return false;
      }

      result = new(v0, v1, v2, v3, v4, v5, v6, v7);
      return true;
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool Equals(PermissionMask512 other)
      => _low.Equals(other._low) && _high.Equals(other._high);

   /// <inheritdoc />
   public override bool Equals(object? obj)
      => obj is PermissionMask512 other && Equals(other);

   /// <inheritdoc />
   public override int GetHashCode()
      => HashCode.Combine(_low, _high);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask512 operator |(PermissionMask512 left, PermissionMask512 right)
      => left.Union(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask512 operator &(PermissionMask512 left, PermissionMask512 right)
      => left.Intersect(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask512 operator ^(PermissionMask512 left, PermissionMask512 right)
      => left.SymmetricExcept(right);

   /// <summary>Inverts all 512 bits of the mask.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask512 operator ~(PermissionMask512 mask)
      => new(
         ~mask._low[0].RawValue,
         ~mask._low[1].RawValue,
         ~mask._low[2].RawValue,
         ~mask._low[3].RawValue,
         ~mask._high[0].RawValue,
         ~mask._high[1].RawValue,
         ~mask._high[2].RawValue,
         ~mask._high[3].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static bool operator ==(PermissionMask512 left, PermissionMask512 right)
      => left.Equals(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static bool operator !=(PermissionMask512 left, PermissionMask512 right)
      => !left.Equals(right);
}
