// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>How the value of a field is stored.</summary>
public enum StorageKind
{
    /// <summary>A text value.</summary>
    Text,

    /// <summary>A signed 64-bit integer.</summary>
    Integer,

    /// <summary>A yes or no value.</summary>
    Flag,

    /// <summary>A point in time.</summary>
    Date,

    /// <summary>Opaque bytes, at most 64 KiB.</summary>
    Binary,

    /// <summary>A group of named parts, each holding one value of another storage kind.</summary>
    Group,
}
