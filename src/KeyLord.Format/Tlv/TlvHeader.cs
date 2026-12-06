// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>The seven-byte header of a TLV element.</summary>
/// <param name="Tag">The element tag.</param>
/// <param name="Type">The value type.</param>
/// <param name="Length">The value length in bytes.</param>
public readonly record struct TlvHeader(ushort Tag, TlvType Type, uint Length)
{
    /// <summary>The encoded size of a header in bytes.</summary>
    public const int Size = 7;

    /// <summary>Gets a value indicating whether the tag is ignorable (bit 15 set).</summary>
    public bool IsIgnorable => (Tag & 0x8000) != 0;
}
