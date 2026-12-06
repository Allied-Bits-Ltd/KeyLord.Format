// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

using System.Buffers.Binary;
using System.Text;

/// <summary>Decodes the values of TLV elements whose length the reader has already checked.</summary>
public static class TlvValues
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>Reads a little-endian signed 64-bit integer.</summary>
    /// <param name="value">Exactly 8 bytes.</param>
    /// <returns>The integer.</returns>
    public static long ReadInt64(ReadOnlySpan<byte> value)
    {
        RequireLength(value, 8);
        return BinaryPrimitives.ReadInt64LittleEndian(value);
    }

    /// <summary>Reads a boolean stored as 0x00 or 0x01.</summary>
    /// <param name="value">Exactly 1 byte.</param>
    /// <returns>The boolean.</returns>
    public static bool ReadBool(ReadOnlySpan<byte> value)
    {
        RequireLength(value, 1);
        if (value[0] > 1)
        {
            throw new VaultFormatException(FormatError.Corrupt, "Boolean value is neither 0 nor 1.");
        }

        return value[0] == 1;
    }

    /// <summary>Reads a 16-byte identifier.</summary>
    /// <param name="value">Exactly 16 bytes.</param>
    /// <returns>The identifier.</returns>
    public static Id16 ReadId(ReadOnlySpan<byte> value)
    {
        RequireLength(value, 16);
        return Id16.FromBytes(value);
    }

    /// <summary>Reads a timestamp.</summary>
    /// <param name="value">Exactly 8 bytes.</param>
    /// <returns>The timestamp.</returns>
    public static VaultTimestamp ReadTimestamp(ReadOnlySpan<byte> value) => new(ReadInt64(value));

    /// <summary>Reads strict UTF-8 text: no byte order mark, no overlong forms, no surrogates.</summary>
    /// <param name="value">The encoded text.</param>
    /// <returns>The string.</returns>
    public static string ReadString(ReadOnlySpan<byte> value)
    {
        if (value.Length >= 3 && value[0] == 0xEF && value[1] == 0xBB && value[2] == 0xBF)
        {
            throw new VaultFormatException(FormatError.Corrupt, "String starts with a byte order mark.");
        }

        try
        {
            return StrictUtf8.GetString(value);
        }
        catch (DecoderFallbackException)
        {
            throw new VaultFormatException(FormatError.Corrupt, "String is not valid UTF-8.");
        }
        catch (ArgumentException)
        {
            throw new VaultFormatException(FormatError.Corrupt, "String is not valid UTF-8.");
        }
    }

    /// <summary>Checks the value rules of a type: the fixed length, the Bool value and strict UTF-8 text.</summary>
    /// <param name="type">The value type.</param>
    /// <param name="value">The encoded value.</param>
    /// <returns>True if the value satisfies the rules of its type.</returns>
    internal static bool IsValid(TlvType type, ReadOnlySpan<byte> value)
    {
        switch (type)
        {
            case TlvType.Int64:
            case TlvType.Timestamp:
                return value.Length == 8;
            case TlvType.Bool:
                return value.Length == 1 && value[0] <= 1;
            case TlvType.Uuid:
            case TlvType.ObjectRef:
            case TlvType.ChangeRef:
                return value.Length == 16;
            case TlvType.String:
                try
                {
                    ReadString(value);
                    return true;
                }
                catch (VaultFormatException)
                {
                    return false;
                }

            default:
                return true;
        }
    }

    private static void RequireLength(ReadOnlySpan<byte> value, int expected)
    {
        if (value.Length != expected)
        {
            throw new VaultFormatException(FormatError.Corrupt, "Wrong length for a fixed-size type.");
        }
    }
}
