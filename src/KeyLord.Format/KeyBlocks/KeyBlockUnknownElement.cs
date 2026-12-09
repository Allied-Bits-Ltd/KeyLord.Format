// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>
/// An ignorable element at the key-block root or inside a lineage link. Such elements are not covered by any signature, so an
/// application can list them (a hidden-data view) and offer to purge them.
/// </summary>
/// <param name="LinkEpoch">The epoch of the link that holds the element, or null when it sits at the key-block root.</param>
/// <param name="Tag">The element tag.</param>
/// <param name="EncodedLength">The length of the complete encoding, TLV header included.</param>
public sealed record KeyBlockUnknownElement(uint? LinkEpoch, ushort Tag, int EncodedLength);
