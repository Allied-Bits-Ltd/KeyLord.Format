// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Tlv;

/// <summary>The decoded manifest of a vault.</summary>
/// <param name="Info">The vault-level information.</param>
/// <param name="KeyBlockDigest">SHA-256 of the header followed by the key block, 32 bytes.</param>
/// <param name="Objects">The listed objects, sorted by raw object identifier.</param>
/// <param name="UnknownElements">Root-level elements this reader does not know, as read; a save regenerates the manifest and does not write them back.</param>
public sealed record Manifest(
    ManifestInfo Info,
    ReadOnlyMemory<byte> KeyBlockDigest,
    IReadOnlyList<ManifestEntry> Objects,
    IReadOnlyList<TlvElement> UnknownElements);
