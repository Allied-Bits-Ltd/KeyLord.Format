// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using System.Security.Cryptography;

/// <summary>A pinned byte buffer for secret material that is zeroed when disposed.</summary>
public sealed class SecretBuffer : IDisposable
{
    private byte[]? _array;

    private SecretBuffer(byte[] pinnedArray)
    {
        _array = pinnedArray;
        Length = pinnedArray.Length;
    }

    /// <summary>Gets the length of the buffer in bytes.</summary>
    public int Length { get; }

    /// <summary>Gets the contents. Throws <see cref="ObjectDisposedException"/> after <see cref="Dispose"/>.</summary>
    public Span<byte> Span => (_array ?? throw new ObjectDisposedException(nameof(SecretBuffer))).AsSpan();

    /// <summary>Allocates a zero-filled buffer.</summary>
    /// <param name="length">The length in bytes.</param>
    /// <returns>The buffer.</returns>
    public static SecretBuffer Allocate(int length) => new(GC.AllocateArray<byte>(length, pinned: true));

    /// <summary>Allocates a buffer holding a copy of <paramref name="source"/>.</summary>
    /// <param name="source">The bytes to copy.</param>
    /// <returns>The buffer.</returns>
    public static SecretBuffer CopyOf(ReadOnlySpan<byte> source)
    {
        var array = GC.AllocateUninitializedArray<byte>(source.Length, pinned: true);
        source.CopyTo(array);
        return new SecretBuffer(array);
    }

    /// <summary>Zeroes the contents and releases the buffer.</summary>
    public void Dispose()
    {
        var array = _array;
        if (array is not null)
        {
            CryptographicOperations.ZeroMemory(array);
            _array = null;
        }
    }

    /// <summary>Takes ownership of an array allocated with <c>GC.AllocateArray(..., pinned: true)</c>.</summary>
    /// <param name="pinnedArray">The pinned array.</param>
    /// <returns>The buffer.</returns>
    internal static SecretBuffer Wrap(byte[] pinnedArray) => new(pinnedArray);
}
