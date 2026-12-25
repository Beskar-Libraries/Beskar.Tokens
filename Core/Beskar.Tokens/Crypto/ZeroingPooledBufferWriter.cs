using System.Buffers;
using System.Security.Cryptography;

namespace Beskar.Tokens.Crypto;

/// <summary>
/// Pooled <see cref="IBufferWriter{T}"/> backed by <see cref="ArrayPool{T}.Shared"/> that deterministically zeroes
/// written bytes on growth and disposal so serialized token payloads never linger on the managed heap.
/// </summary>
internal sealed class ZeroingPooledBufferWriter : IBufferWriter<byte>, IDisposable
{
   private byte[] _buffer;
   private int _written;
   private int _highWaterMark;
   private bool _disposed;

   public ZeroingPooledBufferWriter(int initialCapacity = 256)
   {
      _buffer = ArrayPool<byte>.Shared.Rent(Math.Max(64, initialCapacity));
   }

   public ReadOnlySpan<byte> WrittenSpan
   {
      get
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _buffer.AsSpan(0, _written);
      }
   }

   public void Advance(int count)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (count < 0 || _written + count > _buffer.Length)
      {
         throw new ArgumentOutOfRangeException(nameof(count));
      }

      _written += count;

      if (_written > _highWaterMark)
      {
         _highWaterMark = _written;
      }
   }

   public Memory<byte> GetMemory(int sizeHint = 0)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      EnsureCapacity(sizeHint);
      _highWaterMark = _buffer.Length;
      return _buffer.AsMemory(_written);
   }

   public Span<byte> GetSpan(int sizeHint = 0)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      EnsureCapacity(sizeHint);
      _highWaterMark = _buffer.Length;
      return _buffer.AsSpan(_written);
   }

   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;

      var clearLen = Math.Min(_buffer.Length, Math.Max(_written, _highWaterMark));

      if (clearLen > 0)
      {
         CryptographicOperations.ZeroMemory(_buffer.AsSpan(0, clearLen));
      }

      var toReturn = _buffer;
      _buffer = [];
      _written = 0;
      _highWaterMark = 0;

      if (toReturn.Length > 0)
      {
         ArrayPool<byte>.Shared.Return(toReturn);
      }
   }

   private void EnsureCapacity(int sizeHint)
   {
      var required = Math.Max(sizeHint, 1);

      if (_buffer.Length - _written >= required)
      {
         return;
      }

      var minNeeded = checked(_written + required);
      var doubled = _buffer.Length <= int.MaxValue / 2 ? _buffer.Length * 2 : int.MaxValue;
      var newSize = Math.Max(doubled, minNeeded);
      var newBuffer = ArrayPool<byte>.Shared.Rent(newSize);
      _buffer.AsSpan(0, _written).CopyTo(newBuffer);

      var clearLen = Math.Min(_buffer.Length, Math.Max(_written, _highWaterMark));

      if (clearLen > 0)
      {
         CryptographicOperations.ZeroMemory(_buffer.AsSpan(0, clearLen));
      }

      ArrayPool<byte>.Shared.Return(_buffer);
      _buffer = newBuffer;
      _highWaterMark = _written;
   }
}
