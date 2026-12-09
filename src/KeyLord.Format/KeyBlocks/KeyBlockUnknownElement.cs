// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>Where in the key block an ignorable element sits.</summary>
public enum KeyBlockUnknownLocation
{
    /// <summary>At the key-block root.</summary>
    Root,

    /// <summary>Inside the core.</summary>
    Core,

    /// <summary>Inside a slot.</summary>
    Slot,

    /// <summary>Inside the lineage container, outside any link.</summary>
    Lineage,

    /// <summary>Inside a lineage link.</summary>
    Link,

    /// <summary>Inside the attribution container.</summary>
    Attribution,
}

/// <summary>
/// An ignorable element somewhere in the key block. Such elements count toward one size limit; elements outside the core are
/// not covered by any signature that this reader can use against a member, so an application can list them (a hidden-data view).
/// </summary>
/// <param name="LinkEpoch">The epoch of the link that holds the element, or null when it is not inside a link.</param>
/// <param name="Tag">The element tag.</param>
/// <param name="EncodedLength">The length of the complete encoding, TLV header included.</param>
/// <param name="Location">Where the element sits.</param>
/// <param name="SlotId">The slot that holds the element, or null when it is not inside a slot.</param>
public sealed record KeyBlockUnknownElement(
    uint? LinkEpoch,
    ushort Tag,
    int EncodedLength,
    KeyBlockUnknownLocation Location = KeyBlockUnknownLocation.Root,
    Id16? SlotId = null);
