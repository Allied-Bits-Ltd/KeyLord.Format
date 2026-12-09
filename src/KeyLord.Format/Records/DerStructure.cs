// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Records;

/// <summary>
/// A structural ASN.1 reader that works on the caller's bytes and copies nothing, so it can check secret key material without
/// leaving copies behind. It checks tags and lengths only: every constructed element is walked to its end, primitive contents are
/// skipped. Definite lengths only, unless indefinite lengths (BER) are allowed.
/// </summary>
internal static class DerStructure
{
    /// <summary>The identifier octet of an INTEGER.</summary>
    public const byte Integer = 0x02;

    /// <summary>The identifier octet of an OCTET STRING.</summary>
    public const byte OctetString = 0x04;

    /// <summary>The identifier octet of an OBJECT IDENTIFIER.</summary>
    public const byte ObjectIdentifier = 0x06;

    /// <summary>The identifier octet of a SEQUENCE.</summary>
    public const byte Sequence = 0x30;

    private const int MaxDepth = 32;

    /// <summary>Tells whether the bytes are exactly one well-formed element.</summary>
    public static bool IsSingleElement(ReadOnlySpan<byte> data, bool allowIndefinite) =>
        TrySkip(data, 0, allowIndefinite, 0, out var end) && end == data.Length;

    /// <summary>
    /// Reads the direct children of the single well-formed element that fills <paramref name="data"/>: the first identifier octet
    /// of each child, in order. Fails when the data is not one well-formed constructed element with the given identifier octet.
    /// </summary>
    public static bool TryReadChildren(ReadOnlySpan<byte> data, byte tag, bool allowIndefinite, List<byte> children)
    {
        children.Clear();
        if (!IsSingleElement(data, allowIndefinite) || data[0] != tag || !TryHeader(data, 0, allowIndefinite, out _, out var contentStart, out var contentLength))
        {
            return false;
        }

        var position = contentStart;
        while (true)
        {
            if (contentLength < 0)
            {
                if (data[position] == 0 && data[position + 1] == 0)
                {
                    return true;
                }
            }
            else if (position == contentStart + contentLength)
            {
                return true;
            }

            children.Add(data[position]);
            if (!TrySkip(data, position, allowIndefinite, 1, out position))
            {
                return false;
            }
        }
    }

    /// <summary>Splits the bytes into consecutive well-formed elements that use every byte; at least one.</summary>
    public static bool TrySplit(ReadOnlySpan<byte> data, bool allowIndefinite, List<Range> elements)
    {
        elements.Clear();
        var position = 0;
        while (position < data.Length)
        {
            if (!TrySkip(data, position, allowIndefinite, 0, out var end))
            {
                return false;
            }

            elements.Add(position..end);
            position = end;
        }

        return elements.Count > 0;
    }

    private static bool TrySkip(ReadOnlySpan<byte> data, int offset, bool allowIndefinite, int depth, out int end)
    {
        end = 0;
        if (depth > MaxDepth || !TryHeader(data, offset, allowIndefinite, out var constructed, out var contentStart, out var contentLength))
        {
            return false;
        }

        if (!constructed)
        {
            end = contentStart + contentLength;
            return true;
        }

        var position = contentStart;
        if (contentLength >= 0)
        {
            var contentEnd = contentStart + contentLength;
            while (position < contentEnd)
            {
                if (!TrySkip(data[..contentEnd], position, allowIndefinite, depth + 1, out position))
                {
                    return false;
                }
            }

            end = contentEnd;
            return true;
        }

        while (true)
        {
            if (position + 2 > data.Length)
            {
                return false;
            }

            if (data[position] == 0 && data[position + 1] == 0)
            {
                end = position + 2;
                return true;
            }

            if (!TrySkip(data, position, allowIndefinite, depth + 1, out position))
            {
                return false;
            }
        }
    }

    /// <summary>Reads an element header; a content length of -1 means an indefinite length.</summary>
    private static bool TryHeader(ReadOnlySpan<byte> data, int offset, bool allowIndefinite, out bool constructed, out int contentStart, out int contentLength)
    {
        constructed = false;
        contentStart = 0;
        contentLength = 0;
        var position = offset;
        if (position >= data.Length)
        {
            return false;
        }

        var identifier = data[position++];
        constructed = (identifier & 0x20) != 0;
        if ((identifier & 0x1F) == 0x1F)
        {
            // High tag number: base-128 octets, at most four.
            var count = 0;
            do
            {
                if (position >= data.Length || ++count > 4)
                {
                    return false;
                }
            }
            while ((data[position++] & 0x80) != 0);
        }

        if (position >= data.Length)
        {
            return false;
        }

        var first = data[position++];
        if (first < 0x80)
        {
            contentLength = first;
        }
        else if (first == 0x80)
        {
            if (!allowIndefinite || !constructed)
            {
                return false;
            }

            contentLength = -1;
        }
        else
        {
            var octets = first & 0x7F;
            if (octets > 4 || position + octets > data.Length)
            {
                return false;
            }

            long length = 0;
            for (var i = 0; i < octets; i++)
            {
                length = (length << 8) | data[position++];
            }

            if (length > int.MaxValue)
            {
                return false;
            }

            contentLength = (int)length;
        }

        contentStart = position;
        return contentLength < 0 || contentLength <= data.Length - contentStart;
    }
}
