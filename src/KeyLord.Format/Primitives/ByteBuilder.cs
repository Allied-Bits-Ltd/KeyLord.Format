// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using System.Buffers.Binary;
using System.Text;

/// <summary>Builds byte strings from little-endian integers and length-prefixed parts.</summary>
internal sealed class ByteBuilder
{
    private readonly List<byte> _bytes = new();

    /// <summary>Appends an ASCII string.</summary>
    /// <param name="text">The text.</param>
    public void AppendAscii(string text) => _bytes.AddRange(Encoding.ASCII.GetBytes(text));

    /// <summary>Appends one byte.</summary>
    /// <param name="value">The value.</param>
    public void AppendU8(byte value) => _bytes.Add(value);

    /// <summary>Appends a little-endian 32-bit unsigned integer.</summary>
    /// <param name="value">The value.</param>
    public void AppendU32(uint value)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, value);
        Append(b);
    }

    /// <summary>Appends a little-endian 64-bit unsigned integer.</summary>
    /// <param name="value">The value.</param>
    public void AppendU64(ulong value)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, value);
        Append(b);
    }

    /// <summary>Appends raw bytes.</summary>
    /// <param name="data">The bytes.</param>
    public void Append(ReadOnlySpan<byte> data)
    {
        foreach (var x in data)
        {
            _bytes.Add(x);
        }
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
        Span<byte> b = stackalloc byte[16];
        id.WriteTo(b);
        Append(b);
    }

    /// <summary>Returns the accumulated bytes.</summary>
    /// <returns>A new array.</returns>
    public byte[] ToArray() => _bytes.ToArray();
}
