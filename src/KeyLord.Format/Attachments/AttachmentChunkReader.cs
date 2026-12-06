// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Attachments;

using System.Security.Cryptography;

/// <summary>Splits a stream into attachment chunks while measuring its size and SHA-256.</summary>
public sealed class AttachmentChunkReader : IDisposable
{
    private readonly Stream _content;
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private long _size;
    private byte[]? _sha256;
    private bool _started;

    /// <summary>Initializes a new instance of the <see cref="AttachmentChunkReader"/> class.</summary>
    /// <param name="content">The content to read. The reader takes ownership and closes it on <see cref="Dispose"/>.</param>
    public AttachmentChunkReader(Stream content)
    {
        ArgumentNullException.ThrowIfNull(content);
        _content = content;
    }

    /// <summary>Gets the number of bytes read; valid once <see cref="ReadChunks"/> has been enumerated to its end.</summary>
    /// <exception cref="InvalidOperationException">The enumeration has not finished.</exception>
    public long Size => _sha256 is null ? throw new InvalidOperationException("The content has not been read completely.") : _size;

    /// <summary>Gets the SHA-256 of the content; valid once <see cref="ReadChunks"/> has been enumerated to its end.</summary>
    /// <exception cref="InvalidOperationException">The enumeration has not finished.</exception>
    public byte[] Sha256 => _sha256 is null ? throw new InvalidOperationException("The content has not been read completely.") : (byte[])_sha256.Clone();

    /// <summary>Returns the number of chunks needed for a content length.</summary>
    /// <param name="size">The content length in bytes, not negative.</param>
    /// <returns>The size divided by the chunk size, rounded up.</returns>
    public static int ChunkCount(long size)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        return checked((int)((size + FormatLimits.ChunkSize - 1) / FormatLimits.ChunkSize));
    }

    /// <summary>
    /// Reads the content chunk by chunk. Every array is a full chunk except the last. The caller owns each array and should
    /// wipe it once it has been used. Only one chunk is held at a time.
    /// </summary>
    /// <returns>The chunks.</returns>
    /// <exception cref="ArgumentException">The content is longer than the attachment size limit.</exception>
    /// <exception cref="InvalidOperationException">The content has already been read.</exception>
    public IEnumerable<byte[]> ReadChunks()
    {
        if (_started)
        {
            throw new InvalidOperationException("The content can be read only once.");
        }

        _started = true;
        while (true)
        {
            var buffer = new byte[FormatLimits.ChunkSize];
            var filled = 0;
            while (filled < buffer.Length)
            {
                var read = _content.Read(buffer, filled, buffer.Length - filled);
                if (read == 0)
                {
                    break;
                }

                filled += read;
            }

            if (filled == 0)
            {
                break;
            }

            _size += filled;
            if (_size > FormatLimits.MaxAttachmentSize)
            {
                CryptographicOperations.ZeroMemory(buffer);
                throw new ArgumentException("The content is longer than an attachment may be.");
            }

            _hash.AppendData(buffer, 0, filled);
            if (filled == buffer.Length)
            {
                yield return buffer;
                continue;
            }

            var last = buffer.AsSpan(0, filled).ToArray();
            CryptographicOperations.ZeroMemory(buffer);
            yield return last;
            break;
        }

        _sha256 = _hash.GetHashAndReset();
    }

    /// <summary>Releases the hash state and closes the content stream.</summary>
    public void Dispose()
    {
        _hash.Dispose();
        _content.Dispose();
    }
}
