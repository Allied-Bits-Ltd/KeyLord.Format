// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using System.Buffers.Binary;

/// <summary>A 16-byte identifier. Ordering is by raw bytes, unsigned and lexicographic.</summary>
public readonly struct Id16 : IEquatable<Id16>, IComparable<Id16>
{
    private readonly ulong _hi;
    private readonly ulong _lo;

    private Id16(ulong hi, ulong lo)
    {
        _hi = hi;
        _lo = lo;
    }

    /// <summary>Gets the all-zero identifier.</summary>
    public static Id16 Nil => default;

    /// <summary>Gets a value indicating whether the version and variant bits are those of a UUID version 4.</summary>
    public bool IsUuidV4
    {
        get
        {
            Span<byte> b = stackalloc byte[16];
            WriteTo(b);
            return (b[6] & 0xF0) == 0x40 && (b[8] & 0xC0) == 0x80;
        }
    }

    /// <summary>Creates an identifier from exactly 16 bytes.</summary>
    /// <param name="sixteen">The bytes.</param>
    /// <returns>The identifier.</returns>
    public static Id16 FromBytes(ReadOnlySpan<byte> sixteen)
    {
        if (sixteen.Length != 16)
        {
            throw new ArgumentException("An identifier is exactly 16 bytes.", nameof(sixteen));
        }

        return new Id16(
            BinaryPrimitives.ReadUInt64BigEndian(sixteen),
            BinaryPrimitives.ReadUInt64BigEndian(sixteen.Slice(8)));
    }

    /// <summary>Creates an identifier from a <see cref="Guid"/> using RFC 9562 byte order.</summary>
    /// <param name="guid">The GUID.</param>
    /// <returns>The identifier.</returns>
    public static Id16 FromGuid(Guid guid)
    {
        Span<byte> b = stackalloc byte[16];
        guid.TryWriteBytes(b, bigEndian: true, out _);
        return FromBytes(b);
    }

    /// <summary>Parses the canonical 8-4-4-4-12 hexadecimal form.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The identifier.</returns>
    public static Id16 Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-')
        {
            throw new FormatException("Not a canonical identifier.");
        }

        var hex = text.Replace("-", string.Empty, StringComparison.Ordinal);
        return FromBytes(Convert.FromHexString(hex));
    }

    /// <summary>Compares two identifiers for equality.</summary>
    /// <param name="left">The first identifier.</param>
    /// <param name="right">The second identifier.</param>
    /// <returns>True if equal.</returns>
    public static bool operator ==(Id16 left, Id16 right) => left.Equals(right);

    /// <summary>Compares two identifiers for inequality.</summary>
    /// <param name="left">The first identifier.</param>
    /// <param name="right">The second identifier.</param>
    /// <returns>True if different.</returns>
    public static bool operator !=(Id16 left, Id16 right) => !left.Equals(right);

    /// <summary>Writes the 16 bytes to <paramref name="destination"/>.</summary>
    /// <param name="destination">A span of at least 16 bytes.</param>
    public void WriteTo(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt64BigEndian(destination, _hi);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(8), _lo);
    }

    /// <summary>Returns the identifier as a new 16-byte array.</summary>
    /// <returns>The bytes.</returns>
    public byte[] ToArray()
    {
        var result = new byte[16];
        WriteTo(result);
        return result;
    }

    /// <summary>Converts the identifier to a <see cref="Guid"/> using RFC 9562 byte order.</summary>
    /// <returns>The GUID.</returns>
    public Guid ToGuid()
    {
        Span<byte> b = stackalloc byte[16];
        WriteTo(b);
        return new Guid(b, bigEndian: true);
    }

    /// <inheritdoc/>
    public int CompareTo(Id16 other)
    {
        var c = _hi.CompareTo(other._hi);
        return c != 0 ? c : _lo.CompareTo(other._lo);
    }

    /// <inheritdoc/>
    public bool Equals(Id16 other) => _hi == other._hi && _lo == other._lo;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is Id16 other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(_hi, _lo);

    /// <summary>Returns the canonical lowercase 8-4-4-4-12 form.</summary>
    /// <returns>The text.</returns>
    public override string ToString()
    {
        Span<byte> b = stackalloc byte[16];
        WriteTo(b);
        var hex = Convert.ToHexStringLower(b);
        return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
    }

    /// <summary>Draws a random UUID version 4.</summary>
    /// <param name="random">The random source.</param>
    /// <returns>The identifier.</returns>
    internal static Id16 NewUuidV4(IRandomSource random)
    {
        Span<byte> b = stackalloc byte[16];
        random.Fill(b);
        return WithUuidV4Bits(b);
    }

    /// <summary>Draws 16 random bytes without setting version bits.</summary>
    /// <param name="random">The random source.</param>
    /// <returns>The identifier.</returns>
    internal static Id16 Random(IRandomSource random)
    {
        Span<byte> b = stackalloc byte[16];
        random.Fill(b);
        return FromBytes(b);
    }

    /// <summary>Sets the UUID version 4 and variant bits on 16 bytes.</summary>
    /// <param name="sixteen">The bytes.</param>
    /// <returns>The identifier.</returns>
    internal static Id16 WithUuidV4Bits(ReadOnlySpan<byte> sixteen)
    {
        Span<byte> b = stackalloc byte[16];
        sixteen.CopyTo(b);
        b[6] = (byte)((b[6] & 0x0F) | 0x40);
        b[8] = (byte)((b[8] & 0x3F) | 0x80);
        return FromBytes(b);
    }
}
