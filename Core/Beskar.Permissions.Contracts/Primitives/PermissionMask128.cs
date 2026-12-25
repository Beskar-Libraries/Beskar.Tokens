using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Runtime.CompilerServices;
using Beskar.Memory.Flags;
using Beskar.Permissions.Contracts.Interfaces;

namespace Beskar.Permissions.Contracts.Primitives;

/// <summary>
/// Zero-allocation, 128-bit permission bitmask backed directly by <see cref="Flags128"/> for O(1) authorization checks.
/// </summary>
public readonly struct PermissionMask128 : IPermissionMask<PermissionMask128>
{
   private const string CompactPrefix = "m1.";
   private const int ByteLength = 16;
   private const int HexLength = 32;

   private readonly Flags128 _flags;

   /// <summary>Initializes a new <see cref="PermissionMask128"/> from an existing <see cref="Flags128"/> value.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128(Flags128 flags)
   {
      _flags = flags;
   }

   /// <summary>Initializes a new <see cref="PermissionMask128"/> from raw 64-bit lanes.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128(ulong low, ulong high)
   {
      var flags = default(Flags128);
      flags.SetRawValues(low, high);
      _flags = flags;
   }

   /// <inheritdoc />
   public static PermissionMask128 Empty => default;

   /// <summary>Gets a mask with all 128 bits set.</summary>
   public static PermissionMask128 AllBits => new(ulong.MaxValue, ulong.MaxValue);

   /// <inheritdoc />
   public static int BitCapacity => 128;

   /// <summary>Gets the lower 64 bits (indices 0..63).</summary>
   public ulong Low
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags[0].RawValue;
   }

   /// <summary>Gets the upper 64 bits (indices 64..127).</summary>
   public ulong High
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags[1].RawValue;
   }

   /// <inheritdoc />
   public bool IsEmpty
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => (_flags[0].RawValue | _flags[1].RawValue) == 0;
   }

   /// <inheritdoc />
   public int Count
   {
      [MethodImpl(MethodImplOptions.AggressiveInlining)]
      get => _flags.CountSetBits();
   }

   /// <summary>Returns the underlying <see cref="Flags128"/> storage value.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public Flags128 ToFlags128()
      => _flags;

   /// <summary>Creates a <see cref="PermissionMask128"/> from a <see cref="Flags128"/> value.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask128 FromFlags128(Flags128 flags)
      => new(flags);

   /// <summary>Creates a <see cref="PermissionMask128"/> with a single bit set.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask128 FromBit(int bitIndex)
   {
      if ((uint)bitIndex >= 128)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      return bitIndex < 64
         ? new(1UL << bitIndex, 0UL)
         : new(0UL, 1UL << (bitIndex - 64));
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasBit(int bitIndex)
      => (uint)bitIndex < 128 && _flags.Get(bitIndex);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128 WithBit(int bitIndex)
   {
      if ((uint)bitIndex >= 128)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      var copy = _flags;
      copy.Set(bitIndex, true);
      return new(copy);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128 WithoutBit(int bitIndex)
   {
      if ((uint)bitIndex >= 128)
      {
         throw new ArgumentOutOfRangeException(nameof(bitIndex));
      }

      var copy = _flags;
      copy.Set(bitIndex, false);
      return new(copy);
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasAll(PermissionMask128 required)
      => (_flags[0].RawValue & required._flags[0].RawValue) == required._flags[0].RawValue
         && (_flags[1].RawValue & required._flags[1].RawValue) == required._flags[1].RawValue;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasAny(PermissionMask128 required)
      => required.IsEmpty
         || ((_flags[0].RawValue & required._flags[0].RawValue) | (_flags[1].RawValue & required._flags[1].RawValue)) != 0;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool HasNone(PermissionMask128 forbidden)
      => ((_flags[0].RawValue & forbidden._flags[0].RawValue) | (_flags[1].RawValue & forbidden._flags[1].RawValue)) == 0;

   /// <summary>Returns <see langword="true"/> when every bit in this mask is also present in <paramref name="superset"/>.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool IsSubsetOf(PermissionMask128 superset)
      => superset.HasAll(this);

   /// <summary>Returns <see langword="true"/> when this mask and <paramref name="other"/> share at least one set bit.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool Overlaps(PermissionMask128 other)
      => ((_flags[0].RawValue & other._flags[0].RawValue) | (_flags[1].RawValue & other._flags[1].RawValue)) != 0;

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128 Union(PermissionMask128 other)
      => new(_flags[0].RawValue | other._flags[0].RawValue, _flags[1].RawValue | other._flags[1].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128 Intersect(PermissionMask128 other)
      => new(_flags[0].RawValue & other._flags[0].RawValue, _flags[1].RawValue & other._flags[1].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128 Except(PermissionMask128 excluded)
      => new(_flags[0].RawValue & ~excluded._flags[0].RawValue, _flags[1].RawValue & ~excluded._flags[1].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public PermissionMask128 SymmetricExcept(PermissionMask128 other)
      => new(_flags[0].RawValue ^ other._flags[0].RawValue, _flags[1].RawValue ^ other._flags[1].RawValue);

   /// <summary>Writes the 16-byte little-endian binary representation into <paramref name="destination"/>.</summary>
   public bool TryWriteBytes(Span<byte> destination)
   {
      if (destination.Length < ByteLength)
      {
         return false;
      }

      BinaryPrimitives.WriteUInt64LittleEndian(destination[..8], _flags[0].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(destination[8..16], _flags[1].RawValue);
      return true;
   }

   /// <summary>Reads a 16-byte little-endian binary representation into a <see cref="PermissionMask128"/>.</summary>
   public static bool TryReadBytes(ReadOnlySpan<byte> source, out PermissionMask128 mask)
   {
      if (source.Length != ByteLength)
      {
         mask = default;
         return false;
      }

      var low = BinaryPrimitives.ReadUInt64LittleEndian(source[..8]);
      var high = BinaryPrimitives.ReadUInt64LittleEndian(source[8..16]);
      mask = new(low, high);
      return true;
   }

   /// <inheritdoc />
   public bool TryFormatCompact(Span<char> destination, out int charsWritten)
   {
      Span<byte> bytes = stackalloc byte[ByteLength];
      BinaryPrimitives.WriteUInt64LittleEndian(bytes[..8], _flags[0].RawValue);
      BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..16], _flags[1].RawValue);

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
      Span<char> buf = stackalloc char[CompactPrefix.Length + 24];
      TryFormatCompact(buf, out var written);
      return new string(buf[..written]);
   }

   /// <inheritdoc />
   public static bool TryParseCompact(ReadOnlySpan<char> input, out PermissionMask128 result)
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

      if (payload.Length > 22)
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

      Span<char> canonical = stackalloc char[24];
      var canonicalLen = Base64Url.EncodeToChars(decoded[..bytesWritten], canonical);

      if (!canonical[..canonicalLen].SequenceEqual(payload))
      {
         return false;
      }

      var low = BinaryPrimitives.ReadUInt64LittleEndian(decoded[..8]);
      var high = BinaryPrimitives.ReadUInt64LittleEndian(decoded[8..16]);
      result = new(low, high);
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

      if (!_flags[1].RawValue.TryFormat(destination[..16], out _, hexFormat, CultureInfo.InvariantCulture)
         || !_flags[0].RawValue.TryFormat(destination[16..32], out _, hexFormat, CultureInfo.InvariantCulture))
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
   public static PermissionMask128 Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);
      return Parse(s.AsSpan(), provider);
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out PermissionMask128 result)
      => TryParse(s.AsSpan(), provider, out result);

   /// <inheritdoc />
   public static PermissionMask128 Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
   {
      if (!TryParse(s, provider, out var result))
      {
         throw new FormatException("Input is not a valid PermissionMask128 representation.");
      }

      return result;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out PermissionMask128 result)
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

      if (!ulong.TryParse(s[..16], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var high)
         || !ulong.TryParse(s[16..32], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var low))
      {
         return false;
      }

      result = new(low, high);
      return true;
   }

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public bool Equals(PermissionMask128 other)
      => _flags.Equals(other._flags);

   /// <inheritdoc />
   public override bool Equals(object? obj)
      => obj is PermissionMask128 other && Equals(other);

   /// <inheritdoc />
   public override int GetHashCode()
      => _flags.GetHashCode();

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask128 operator |(PermissionMask128 left, PermissionMask128 right)
      => left.Union(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask128 operator &(PermissionMask128 left, PermissionMask128 right)
      => left.Intersect(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask128 operator ^(PermissionMask128 left, PermissionMask128 right)
      => left.SymmetricExcept(right);

   /// <summary>Inverts all 128 bits of the mask.</summary>
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static PermissionMask128 operator ~(PermissionMask128 mask)
      => new(~mask._flags[0].RawValue, ~mask._flags[1].RawValue);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static bool operator ==(PermissionMask128 left, PermissionMask128 right)
      => left.Equals(right);

   /// <inheritdoc />
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static bool operator !=(PermissionMask128 left, PermissionMask128 right)
      => !left.Equals(right);
}
