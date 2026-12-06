// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.TestSupport;

/// <summary>A read-only stream over a byte array that throws when a read goes past a given offset.</summary>
internal sealed class OverReadGuardStream : Stream
{
    private readonly byte[] _data;
    private readonly int _limit;
    private int _position;

    public OverReadGuardStream(byte[] data, int limit)
    {
        _data = data;
        _limit = limit;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => _data.Length;

    public override long Position
    {
        get => _position;
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (_position + buffer.Length > _limit)
        {
            throw new InvalidOperationException("Read past the allowed offset.");
        }

        var n = Math.Min(buffer.Length, _data.Length - _position);
        _data.AsSpan(_position, n).CopyTo(buffer);
        _position += n;
        return n;
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
