// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>The value type of a TLV element.</summary>
public enum TlvType : byte
{
    /// <summary>A sequence of elements.</summary>
    Container = 0x01,

    /// <summary>Opaque bytes.</summary>
    Bytes = 0x02,

    /// <summary>Strict UTF-8 text.</summary>
    String = 0x03,

    /// <summary>A signed 64-bit integer.</summary>
    Int64 = 0x04,

    /// <summary>A boolean stored as 0x00 or 0x01.</summary>
    Bool = 0x05,

    /// <summary>A 16-byte identifier.</summary>
    Uuid = 0x06,

    /// <summary>Signed milliseconds since the Unix epoch.</summary>
    Timestamp = 0x07,

    /// <summary>A reference to an object identifier.</summary>
    ObjectRef = 0x08,

    /// <summary>A reference to a change identifier.</summary>
    ChangeRef = 0x09,
}
