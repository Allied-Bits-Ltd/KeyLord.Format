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
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Revision = ").Append(Revision).Append(", WriterDeviceId = ").Append(WriterDeviceId).Append(", VaultNameLength = ").Append(VaultName?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    private readonly IReadOnlyList<TlvElement> _unknownElements = [];

    /// <summary>Gets the elements of the vault information that this reader does not know, as read; a save does not write them back; null is read as empty.</summary>
    public IReadOnlyList<TlvElement> UnknownElements
    {
        get => _unknownElements;
        init => _unknownElements = value ?? [];
    }
}
