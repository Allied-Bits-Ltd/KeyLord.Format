// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

using System.Buffers.Binary;

/// <summary>Reads the elements of a TLV sequence, rejecting any malformed element.</summary>
public ref struct TlvReader
{
    private readonly ReadOnlySpan<byte> _sequence;
    private readonly bool _deferValueChecks;
    private int _position;

    /// <summary>Initializes a new instance of the <see cref="TlvReader"/> struct.</summary>
    /// <param name="sequence">The encoded elements.</param>
    public TlvReader(ReadOnlySpan<byte> sequence)
    {
        _sequence = sequence;
        _position = 0;
    }

    /// <summary>Initializes a new instance of the <see cref="TlvReader"/> struct that may defer the value rules.</summary>
    /// <param name="sequence">The encoded elements.</param>
    /// <param name="deferValueChecks">
    /// When true, the fixed lengths of fixed-size types and the Bool values are not checked here; the caller checks them later
    /// (see <see cref="TlvValues.IsValid"/>). The structure (header, length within the container) is always checked.
    /// </param>
    internal TlvReader(ReadOnlySpan<byte> sequence, bool deferValueChecks)
        : this(sequence)
    {
        _deferValueChecks = deferValueChecks;
    }

    /// <summary>Gets a value indicating whether every element has been read.</summary>
    public readonly bool End => _position >= _sequence.Length;

    /// <summary>Reads the next element.</summary>
    /// <param name="header">The element header.</param>
    /// <param name="value">The element value.</param>
    /// <param name="elementOffset">The offset of the element's first byte within the sequence.</param>
    /// <returns>True if an element was read; false at the end of the sequence.</returns>
    /// <exception cref="VaultFormatException">The element is malformed.</exception>
    public bool TryRead(out TlvHeader header, out ReadOnlySpan<byte> value, out int elementOffset)
    {
        header = default;
        value = default;
        elementOffset = _position;
        if (End)
        {
            return false;
        }

        var remaining = _sequence.Length - _position;
        if (remaining < TlvHeader.Size)
        {
            throw Corrupt("Truncated element header.");
        }

        var head = _sequence.Slice(_position, TlvHeader.Size);
        var tag = BinaryPrimitives.ReadUInt16LittleEndian(head);
        var typeByte = head[2];
        var length = BinaryPrimitives.ReadUInt32LittleEndian(head.Slice(3));
        if (typeByte < (byte)TlvType.Container || typeByte > (byte)TlvType.ChangeRef)
        {
            throw Corrupt("Unknown element type.");
        }

        if (length > (uint)(remaining - TlvHeader.Size))
        {
            throw Corrupt("Element length exceeds its container.");
        }

        var type = (TlvType)typeByte;
        var fixedLength = type switch
        {
            TlvType.Int64 or TlvType.Timestamp => 8,
            TlvType.Bool => 1,
            TlvType.Uuid or TlvType.ObjectRef or TlvType.ChangeRef => 16,
            _ => -1,
        };
        if (!_deferValueChecks && fixedLength >= 0 && length != (uint)fixedLength)
        {
            throw Corrupt("Wrong length for a fixed-size type.");
        }

        var body = _sequence.Slice(_position + TlvHeader.Size, (int)length);
        if (!_deferValueChecks && type == TlvType.Bool && body[0] > 1)
        {
            throw Corrupt("Boolean value is neither 0 nor 1.");
        }

        header = new TlvHeader(tag, type, length);
        value = body;
        _position += TlvHeader.Size + (int)length;
        return true;
    }

    private static VaultFormatException Corrupt(string detail) => new(FormatError.Corrupt, detail);
}
