// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.TestSupport;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// A repeatable random source: the output stream is SHA-256(seed || u32(0)) || SHA-256(seed || u32(1)) || ...
/// </summary>
internal sealed class DeterministicRandom : IRandomSource
{
    private readonly byte[] _seed;
    private uint _counter;
    private byte[] _block = Array.Empty<byte>();
    private int _offset;

    public DeterministicRandom(string seed)
    {
        _seed = Encoding.UTF8.GetBytes(seed);
    }

    public void Fill(Span<byte> destination)
    {
        for (var i = 0; i < destination.Length; i++)
        {
            if (_offset >= _block.Length)
            {
                var input = new byte[_seed.Length + 4];
                _seed.CopyTo(input, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(_seed.Length), _counter++);
                _block = SHA256.HashData(input);
                _offset = 0;
            }

            destination[i] = _block[_offset++];
        }
    }
}
