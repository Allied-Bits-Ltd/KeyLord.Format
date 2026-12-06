// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Buffers.Binary;

/// <summary>The fixed 32-byte header at the start of a vault file.</summary>
/// <param name="FormatMinor">The <c>format_minor</c>; any value is accepted on read, and writers emit 0.</param>
/// <param name="Flags">The flags. Bits 0–7 are informational; bits 8–15 are critical.</param>
/// <param name="VaultId">The vault identifier.</param>
/// <param name="KeyBlockLength">The length of the key block in bytes.</param>
public sealed record VaultHeader(byte FormatMinor, ushort Flags, Id16 VaultId, uint KeyBlockLength)
{
    /// <summary>The length of the header in bytes.</summary>
    public const int Length = 32;

    /// <summary>The format major version this library reads and writes.</summary>
    public const byte FormatMajor = 4;

    /// <summary>The flag bit that marks an attribution signature in the key block.</summary>
    public const ushort AttributionFlag = 0x0001;

    private const ushort CriticalFlags = 0xFF00;

    /// <summary>Gets a value indicating whether flag bit 0 announces an attribution signature.</summary>
    public bool HasAttribution => (Flags & AttributionFlag) != 0;

    /// <summary>Parses a header.</summary>
    /// <param name="header32">Exactly the 32 header bytes.</param>
    /// <returns>The header.</returns>
    /// <exception cref="VaultFormatException">The header is malformed or uses an unsupported version.</exception>
    public static VaultHeader Parse(ReadOnlySpan<byte> header32)
    {
        if (header32.Length != Length)
        {
            throw Corrupt("The header is not 32 bytes.");
        }

        if (header32[0] != (byte)'K' || header32[1] != (byte)'L' || header32[2] != (byte)'R' || header32[3] != (byte)'D')
        {
            throw Corrupt("Wrong magic.");
        }

        if (header32[4] != FormatMajor)
        {
            throw new VaultFormatException(FormatError.UnsupportedVersion, "Unsupported format major version.");
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(header32.Slice(6)) != Length)
        {
            throw Corrupt("Wrong header length.");
        }

        var flags = BinaryPrimitives.ReadUInt16LittleEndian(header32.Slice(8));
        if ((flags & CriticalFlags) != 0)
        {
            throw new VaultFormatException(FormatError.UnsupportedVersion, "Unknown critical header flag.");
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(header32.Slice(10)) != 0)
        {
            throw Corrupt("Reserved header field is not zero.");
        }

        var keyBlockLength = BinaryPrimitives.ReadUInt32LittleEndian(header32.Slice(28));
        if (keyBlockLength is 0 or > FormatLimits.MaxKeyBlockLength)
        {
            throw Corrupt("Key block length out of range.");
        }

        return new VaultHeader(header32[5], flags, Id16.FromBytes(header32.Slice(12, 16)), keyBlockLength);
    }

    /// <summary>Writes the header. The major version, header length and reserved field are always 4, 32 and 0.</summary>
    /// <param name="destination">A span of at least 32 bytes.</param>
    /// <exception cref="ArgumentException">The destination is too short, a critical flag bit is set, or the key block length is out of range.</exception>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < Length)
        {
            throw new ArgumentException("The destination is shorter than 32 bytes.", nameof(destination));
        }

        if ((Flags & CriticalFlags) != 0)
        {
            throw new ArgumentException("Critical flag bits 8 to 15 are not defined.", nameof(destination));
        }

        if (KeyBlockLength is 0 or > FormatLimits.MaxKeyBlockLength)
        {
            throw new ArgumentException("The key block length must be 1 to 2,097,152 bytes.", nameof(destination));
        }

        destination[0] = (byte)'K';
        destination[1] = (byte)'L';
        destination[2] = (byte)'R';
        destination[3] = (byte)'D';
        destination[4] = FormatMajor;
        destination[5] = FormatMinor;
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(6), Length);
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(8), Flags);
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(10), 0);
        VaultId.WriteTo(destination.Slice(12));
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(28), KeyBlockLength);
    }

    private static VaultFormatException Corrupt(string detail) => new(FormatError.Corrupt, detail);
}
