// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>Encodes TLV sequences canonically: elements in ascending tag order, repeats in the order given.</summary>
public static class TlvEncoder
{
    /// <summary>Encodes a sequence of elements.</summary>
    /// <param name="sequence">The elements, in any order.</param>
    /// <returns>The encoded bytes; the caller owns them.</returns>
    public static byte[] Encode(IEnumerable<TlvElement> sequence)
    {
        ArgumentNullException.ThrowIfNull(sequence);
        var sorted = Sort(sequence);
        using var builder = new ByteBuilder(EncodedLength(sorted));
        Write(builder, sorted);
        return builder.ToArray();
    }

    /// <summary>Returns the length that <see cref="Encode"/> would produce.</summary>
    /// <param name="sequence">The elements.</param>
    /// <returns>The length in bytes.</returns>
    public static int EncodedLength(IEnumerable<TlvElement> sequence)
    {
        ArgumentNullException.ThrowIfNull(sequence);
        var total = 0;
        foreach (var element in sequence)
        {
            total = checked(total + element.EncodedLength);
        }

        return total;
    }

    private static TlvElement[] Sort(IEnumerable<TlvElement> sequence) => sequence.OrderBy(static e => e.Tag).ToArray();

    private static void Write(ByteBuilder builder, IReadOnlyList<TlvElement> sorted)
    {
        foreach (var element in sorted)
        {
            if (element.Raw is { } raw)
            {
                builder.Append(raw.Span);
                continue;
            }

            builder.AppendU8((byte)(element.Tag & 0xFF));
            builder.AppendU8((byte)(element.Tag >> 8));
            builder.AppendU8((byte)element.Type);
            builder.AppendU32((uint)(element.EncodedLength - TlvHeader.Size));
            if (element.Type == TlvType.Container)
            {
                Write(builder, Sort(element.Children));
            }
            else
            {
                builder.Append(element.Value.Span);
            }
        }
    }
}
