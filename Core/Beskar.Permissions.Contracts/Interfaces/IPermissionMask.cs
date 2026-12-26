namespace Beskar.Permissions.Contracts.Interfaces;

/// <summary>
/// Abstraction over fixed-width, zero-allocation compile-time permission bitmasks backed by <c>Beskar.Memory.Flags</c>.
/// </summary>
/// <typeparam name="TSelf">The concrete permission mask struct type.</typeparam>
public interface IPermissionMask<TSelf> : IEquatable<TSelf>, ISpanFormattable, ISpanParsable<TSelf>
   where TSelf : struct, IPermissionMask<TSelf>
{
   /// <summary>Gets an empty permission mask with no bits set.</summary>
   public static abstract TSelf Empty { get; }

   /// <summary>Gets the maximum number of permission bits supported by this mask.</summary>
   public static abstract int BitCapacity { get; }

   /// <summary>Gets a value indicating whether no permission bits are set.</summary>
   public bool IsEmpty { get; }

   /// <summary>Gets the number of granted permission bits.</summary>
   public int Count { get; }

   /// <summary>Returns <see langword="true"/> when the bit at <paramref name="bitIndex"/> is set.</summary>
   public bool HasBit(int bitIndex);

   /// <summary>Returns a copy of this mask with <paramref name="bitIndex"/> set.</summary>
   public TSelf WithBit(int bitIndex);

   /// <summary>Returns a copy of this mask with <paramref name="bitIndex"/> cleared.</summary>
   public TSelf WithoutBit(int bitIndex);

   /// <summary>Returns <see langword="true"/> when every bit in <paramref name="required"/> is set in this mask.</summary>
   public bool HasAll(TSelf required);

   /// <summary>Returns <see langword="true"/> when at least one bit in <paramref name="required"/> is set in this mask (returns <see langword="false"/> when <paramref name="required"/> is empty).</summary>
   public bool HasAny(TSelf required);

   /// <summary>Returns <see langword="true"/> when none of the bits in <paramref name="forbidden"/> are set in this mask.</summary>
   public bool HasNone(TSelf forbidden);

   /// <summary>Returns the bitwise union of this mask and <paramref name="other"/>.</summary>
   public TSelf Union(TSelf other);

   /// <summary>Returns the bitwise intersection of this mask and <paramref name="other"/>.</summary>
   public TSelf Intersect(TSelf other);

   /// <summary>Returns bits present in this mask but not in <paramref name="excluded"/>.</summary>
   public TSelf Except(TSelf excluded);

   /// <summary>Returns the bitwise symmetric difference (XOR) of this mask and <paramref name="other"/>.</summary>
   public TSelf SymmetricExcept(TSelf other);

   /// <summary>Formats this mask into a compact URL-safe token claim representation (<c>m1.</c> or <c>m2.</c>).</summary>
   public bool TryFormatCompact(Span<char> destination, out int charsWritten);

   /// <summary>Formats this mask into a compact URL-safe token claim string.</summary>
   public string ToCompactString();

   /// <summary>Parses a compact URL-safe token claim representation into a mask.</summary>
   public static abstract bool TryParseCompact(ReadOnlySpan<char> input, out TSelf result);

   /// <summary>Computes the bitwise union of two masks.</summary>
   public static abstract TSelf operator |(TSelf left, TSelf right);

   /// <summary>Computes the bitwise intersection of two masks.</summary>
   public static abstract TSelf operator &(TSelf left, TSelf right);

   /// <summary>Computes the bitwise XOR of two masks.</summary>
   public static abstract TSelf operator ^(TSelf left, TSelf right);

   /// <summary>Returns <see langword="true"/> when two masks are equal.</summary>
   public static abstract bool operator ==(TSelf left, TSelf right);

   /// <summary>Returns <see langword="true"/> when two masks are not equal.</summary>
   public static abstract bool operator !=(TSelf left, TSelf right);
}
