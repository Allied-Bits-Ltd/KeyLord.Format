// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects;

/// <summary>
/// Reads a vault file sequentially and strictly. A read that ends early is <see cref="FormatError.Corrupt"/>; buffers grow
/// with the data actually received, so a length field never causes an allocation much larger than the bytes present.
/// </summary>
internal sealed class FileReader
{
    private const int InitialBufferLength = 64 * 1024;

    private readonly Stream _stream;
    private readonly long? _end;
    private long _offset;

    /// <summary>Initializes a new instance of the <see cref="FileReader"/> class.</summary>
    /// <param name="stream">The source, positioned at <paramref name="fileOffset"/>. It is never disposed or moved by seeking.</param>
    /// <param name="fileOffset">The offset in the file at which the stream is positioned.</param>
    internal FileReader(Stream stream, long fileOffset)
    {
        _stream = stream;
        _offset = fileOffset;
        if (stream.CanSeek)
        {
            _end = fileOffset + Math.Max(0, stream.Length - stream.Position);
        }
    }

    /// <summary>Gets the length of the file, when the stream can tell it.</summary>
    internal long? FileLength => _end;

    /// <summary>Gets the number of bytes left in the file, when the stream can tell it.</summary>
    internal long? Remaining => _end - _offset;

    /// <summary>Reads exactly <paramref name="count"/> bytes.</summary>
    /// <param name="count">The number of bytes.</param>
    /// <param name="what">What is being read, for the diagnostic detail.</param>
    /// <returns>A new buffer of exactly <paramref name="count"/> bytes.</returns>
    /// <exception cref="VaultFormatException">The file ends first (<see cref="FormatError.Corrupt"/>).</exception>
    internal byte[] ReadExact(int count, string what) => ReadWithPrefix(ReadOnlySpan<byte>.Empty, count, what);

    /// <summary>Reads one sealed object: its fixed header, then the rest once the length has passed the limits.</summary>
    /// <param name="manifest">Whether the manifest size limit applies.</param>
    /// <param name="checkHeader">Runs on the fixed header before the rest is read; it throws to reject the object.</param>
    /// <returns>The object, or null when the file ends cleanly before it.</returns>
    /// <exception cref="VaultFormatException">
    /// The object is cut short, its length breaks a limit, or the file would exceed 4 GiB (<see cref="FormatError.Corrupt"/>);
    /// or <paramref name="checkHeader"/> rejects it.
    /// </exception>
    internal SealedObject? TryReadSealed(bool manifest, Action<ReadOnlyMemory<byte>> checkHeader)
    {
        var header = new byte[SealedObject.FixedHeaderLength];
        var got = ReadUpTo(header);
        if (got == 0)
        {
            return null;
        }

        if (got < header.Length)
        {
            throw Truncated("a sealed object header");
        }

        var total = SealedObject.TotalLength(header, manifest, long.MaxValue);
        checkHeader(header);
        var start = _offset - SealedObject.FixedHeaderLength;
        if (start + total > FormatLimits.MaxFileLength)
        {
            throw new VaultFormatException(FormatError.Corrupt, "The file exceeds 4 GiB.");
        }

        return SealedObject.ParseOwned(ReadWithPrefix(header, (int)total, "a sealed object"));
    }

    /// <summary>Tells whether the file has ended, reading at most one byte.</summary>
    /// <returns>True if no byte is left.</returns>
    internal bool AtEnd()
    {
        if (Remaining is { } remaining)
        {
            return remaining <= 0;
        }

        Span<byte> one = stackalloc byte[1];
        return ReadUpTo(one) == 0;
    }

    private static VaultFormatException Truncated(string what) => new(FormatError.Corrupt, "The file ends inside " + what + ".");

    private byte[] ReadWithPrefix(ReadOnlySpan<byte> prefix, int total, string what)
    {
        if (Remaining is { } remaining && remaining < total - prefix.Length)
        {
            throw Truncated(what);
        }

        // With a known remaining length the buffer is allocated at once; otherwise it grows with the data received.
        var first = Remaining is null ? Math.Min(total, prefix.Length + InitialBufferLength) : total;
        var buffer = new byte[first];
        prefix.CopyTo(buffer);
        var filled = prefix.Length;
        while (true)
        {
            filled += ReadUpTo(buffer.AsSpan(filled));
            if (filled < buffer.Length)
            {
                throw Truncated(what);
            }

            if (filled == total)
            {
                return buffer;
            }

            Array.Resize(ref buffer, (int)Math.Min(total, 2L * buffer.Length));
        }
    }

    private int ReadUpTo(Span<byte> buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = _stream.Read(buffer[read..]);
            if (n <= 0)
            {
                break;
            }

            read += n;
        }

        _offset += read;
        return read;
    }
}
