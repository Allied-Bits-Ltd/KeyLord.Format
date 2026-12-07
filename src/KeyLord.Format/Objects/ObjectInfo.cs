// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Tlv;

/// <summary>The common header of an object version.</summary>
/// <param name="Kind">The Kind of the object.</param>
/// <param name="Lamport">The Lamport clock value, 1 to 2^62.</param>
/// <param name="DeviceId">The writing device; unverified.</param>
/// <param name="ChangedAt">When the version was written; informational.</param>
/// <param name="Ancestors">The changes this version replaces, newest first; at most 32.</param>
/// <param name="Parent">The owner of the object: the parent folder, record or attachment.</param>
/// <param name="WriterVersion">The application and catalog version of the writer, at most 128 bytes.</param>
/// <param name="ConflictOf">On a conflict copy, the identifier of the winner.</param>
public sealed record ObjectInfo(
    ObjectKind Kind,
    long Lamport,
    Id16 DeviceId,
    VaultTimestamp ChangedAt,
    IReadOnlyList<Id16> Ancestors,
    Id16? Parent,
    string? WriterVersion,
    Id16? ConflictOf)
{
    private readonly IReadOnlyList<TlvElement> _unknownElements = [];
    private readonly IReadOnlyList<TlvElement> _ancestorsUnknownElements = [];

    /// <summary>
    /// Gets the elements of the header that this reader does not know, kept so that they are written back unchanged. Setting
    /// null stores an empty list.
    /// </summary>
    public IReadOnlyList<TlvElement> UnknownElements
    {
        get => _unknownElements;
        init => _unknownElements = value ?? [];
    }

    /// <summary>
    /// Gets the elements inside the <c>Ancestors</c> container that this reader does not know, kept so that they are written
    /// back unchanged in that container, after the ancestors. Setting null stores an empty list.
    /// </summary>
    public IReadOnlyList<TlvElement> AncestorsUnknownElements
    {
        get => _ancestorsUnknownElements;
        init => _ancestorsUnknownElements = value ?? [];
    }
}
