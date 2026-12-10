// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects.Bodies;

/// <summary>A valid version of a deleted-set shard that a device holds outside the file.</summary>
/// <param name="ChangeId">The change identifier of that version.</param>
/// <param name="Entries">Its entries. Entries that belong to another shard are ignored.</param>
public sealed record HeldShardVersion(Id16 ChangeId, IReadOnlyList<DeletedEntry> Entries)
{
    /// <summary>
    /// Gets the Lamport value of that version, 1 to 2^62. A ChangeProtection that re-IDs the vault rebuilds the shards from
    /// the clock values of their inputs, so the caller supplies the version's own values here; with the defaults (0, the nil
    /// device, no time stamp) the rebuilt shard differs from the one a device holding that version in its file builds.
    /// </summary>
    public long Lamport { get; init; }

    /// <summary>Gets the <c>DeviceId</c> of that version; used as <see cref="Lamport"/> is.</summary>
    public Id16 DeviceId { get; init; }

    /// <summary>Gets the <c>ChangedAt</c> time stamp of that version; used as <see cref="Lamport"/> is.</summary>
    public VaultTimestamp? ChangedAt { get; init; }
}
