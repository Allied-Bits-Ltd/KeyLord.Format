// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.ReId;

using System.Buffers.Binary;
using KeyLord.Format.Tlv;

/// <summary>
/// Applies a re-ID mapping to an encoded TLV sequence in place: every <c>ObjectRef</c> value is overwritten with its
/// <see cref="ReIdMap.MapId"/>, every <c>ChangeRef</c> value with its <see cref="ReIdMap.MapChange"/>. Nothing else changes: no
/// re-encoding, no reordering, so plaintexts written non-canonically map identically on every device.
/// </summary>
internal static class ReIdRewriter
{
    private const int IdLength = 16;

    /// <summary>
    /// Maps every reference in the sequence, descending into every container, known or unknown, ignorable or not. A container
    /// whose content does not parse as a TLV sequence (a truncated header, an unknown type byte, a length past its end) is left
    /// unchanged as a whole; its siblings are still mapped. A reference element whose length is not 16 is left unchanged. The
    /// values of other types, <c>Bytes</c> included, are never looked into.
    /// </summary>
    /// <param name="tlvSequence">The encoded elements, for example a whole object plaintext.</param>
    /// <param name="map">The mapping.</param>
    internal static void MapInPlace(Span<byte> tlvSequence, ReIdMap map)
    {
        ArgumentNullException.ThrowIfNull(map);

        // An explicit stack instead of recursion: the nesting depth of a malformed container is bounded only by its length.
        var pending = new Stack<(int Offset, int Length)>();
        pending.Push((0, tlvSequence.Length));
        while (pending.Count > 0)
        {
            var (offset, length) = pending.Pop();
            var sequence = tlvSequence.Slice(offset, length);
            if (!IsWellFormed(sequence))
            {
                continue;
            }

            var position = 0;
            while (position < sequence.Length)
            {
                var type = (TlvType)sequence[position + 2];
                var valueLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(sequence.Slice(position + 3));
                var valueOffset = position + TlvHeader.Size;
                var value = sequence.Slice(valueOffset, valueLength);
                switch (type)
                {
                    case TlvType.Container when valueLength > 0:
                        pending.Push((offset + valueOffset, valueLength));
                        break;
                    case TlvType.ObjectRef when valueLength == IdLength:
                        map.MapId(Id16.FromBytes(value)).WriteTo(value);
                        break;
                    case TlvType.ChangeRef when valueLength == IdLength:
                        map.MapChange(Id16.FromBytes(value)).WriteTo(value);
                        break;
                }

                position = valueOffset + valueLength;
            }
        }
    }

    /// <summary>Checks the structure of a sequence's direct children: complete headers, known type bytes, lengths within the sequence.</summary>
    private static bool IsWellFormed(ReadOnlySpan<byte> sequence)
    {
        var position = 0;
        while (position < sequence.Length)
        {
            if (sequence.Length - position < TlvHeader.Size)
            {
                return false;
            }

            var typeByte = sequence[position + 2];
            if (typeByte < (byte)TlvType.Container || typeByte > (byte)TlvType.ChangeRef)
            {
                return false;
            }

            var valueLength = BinaryPrimitives.ReadUInt32LittleEndian(sequence.Slice(position + 3));
            if (valueLength > (uint)(sequence.Length - position - TlvHeader.Size))
            {
                return false;
            }

            position += TlvHeader.Size + (int)valueLength;
        }

        return true;
    }
}
