// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Builds byte strings from little-endian integers and length-prefixed parts. The content may be secret:
/// every superseded buffer is zeroed, and <see cref="Dispose"/> zeroes the current one.
/// </summary>
internal sealed class ByteBuilder : IDisposable
{
    private static readonly Encoding StrictAscii = Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    private byte[] _buffer;
    private int _length;

    /// <summary>Initializes a new instance of the <see cref="ByteBuilder"/> class.</summary>
    /// <param name="initialCapacity">The initial capacity in bytes.</param>
    public ByteBuilder(int initialCapacity = 64)
    {
        _buffer = new byte[Math.Max(initialCapacity, 16)];
    }

    /// <summary>Gets the number of bytes accumulated so far.</summary>
    public int Length => _length;

    /// <summary>Gets the current backing array (for tests that check wiping).</summary>
    internal byte[] BackingArray => _buffer;

    /// <summary>Appends an ASCII string; throws <see cref="ArgumentException"/> for any other character.</summary>
    /// <param name="text">The text.</param>
    public void AppendAscii(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var count = StrictAscii.GetByteCount(text);
        Reserve(count);
        StrictAscii.GetBytes(text, _buffer.AsSpan(_length, count));
        _length += count;
    }

    /// <summary>Appends one byte.</summary>
    /// <param name="value">The value.</param>
    public void AppendU8(byte value)
    {
        Reserve(1);
        _buffer[_length++] = value;
    }

    /// <summary>Appends a little-endian 32-bit unsigned integer.</summary>
    /// <param name="value">The value.</param>
    public void AppendU32(uint value)
    {
        Reserve(4);
        BinaryPrimitives.WriteUInt32LittleEndian(_buffer.AsSpan(_length), value);
        _length += 4;
    }

    /// <summary>Appends a little-endian 64-bit unsigned integer.</summary>
    /// <param name="value">The value.</param>
    public void AppendU64(ulong value)
    {
        Reserve(8);
        BinaryPrimitives.WriteUInt64LittleEndian(_buffer.AsSpan(_length), value);
        _length += 8;
    }

    /// <summary>Appends raw bytes.</summary>
    /// <param name="data">The bytes.</param>
    public void Append(ReadOnlySpan<byte> data)
    {
        Reserve(data.Length);
        data.CopyTo(_buffer.AsSpan(_length));
        _length += data.Length;
    }

    /// <summary>Appends a 32-bit length followed by the bytes.</summary>
    /// <param name="data">The bytes.</param>
    public void AppendLp(ReadOnlySpan<byte> data)
    {
        AppendU32((uint)data.Length);
        Append(data);
    }

    /// <summary>Appends the 16 bytes of an identifier.</summary>
    /// <param name="id">The identifier.</param>
    public void AppendId(Id16 id)
    {
        Reserve(16);
        id.WriteTo(_buffer.AsSpan(_length));
        _length += 16;
    }

    /// <summary>Gets a view of the accumulated bytes. It is invalidated by any further append and by <see cref="Clear"/>.</summary>
    /// <returns>The view.</returns>
    public ReadOnlySpan<byte> AsSpan() => _buffer.AsSpan(0, _length);

    /// <summary>Returns an exact-length copy of the accumulated bytes. The caller owns (and should wipe) the copy.</summary>
    /// <returns>A new array.</returns>
    public byte[] ToArray() => _buffer.AsSpan(0, _length).ToArray();

    /// <summary>Zeroes the buffer and resets the length to zero.</summary>
    public void Clear()
    {
        CryptographicOperations.ZeroMemory(_buffer);
        _length = 0;
    }

    /// <summary>Zeroes the buffer.</summary>
    public void Dispose() => Clear();

    private void Reserve(int extra)
    {
        var needed = checked(_length + extra);
        if (needed <= _buffer.Length)
        {
            return;
        }

        var newSize = (int)Math.Min(Math.Max((long)_buffer.Length * 2, needed), Array.MaxLength);
        if (newSize < needed)
        {
            throw new OutOfMemoryException();
        }

        var bigger = new byte[newSize];
        _buffer.AsSpan(0, _length).CopyTo(bigger);
        CryptographicOperations.ZeroMemory(_buffer);
        _buffer = bigger;
    }
}
