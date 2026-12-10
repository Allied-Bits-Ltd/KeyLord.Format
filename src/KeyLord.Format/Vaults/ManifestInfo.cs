// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Tlv;

/// <summary>The vault-level information in a manifest.</summary>
/// <param name="Revision">The revision number; informational. A merged save writes the maximum plus one; a save holds it at the Int64 maximum.</param>
/// <param name="SavedAt">When the manifest was written; informational.</param>
/// <param name="Writer">The application that wrote the manifest.</param>
/// <param name="WriterDeviceId">The device that wrote the manifest; unverified.</param>
/// <param name="VaultName">The optional name of the vault.</param>
public sealed record ManifestInfo(long Revision, VaultTimestamp SavedAt, string Writer, Id16 WriterDeviceId, string? VaultName)
{
    private readonly IReadOnlyList<TlvElement> _unknownElements = [];

    /// <summary>Gets the elements of the vault information that this reader does not know, as read; a save does not write them back; null is read as empty.</summary>
    public IReadOnlyList<TlvElement> UnknownElements
    {
        get => _unknownElements;
        init => _unknownElements = value ?? [];
    }
}
