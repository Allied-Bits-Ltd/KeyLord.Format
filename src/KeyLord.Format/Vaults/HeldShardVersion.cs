// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects.Bodies;

/// <summary>
/// A valid version of a deleted-set shard that a device holds outside the file, with the clock values of its header. A repair
/// counts its Lamport value as that of a valid version seen; a ChangeProtection that re-IDs the vault rebuilds the shards from
/// these values, so they must be the version's own, or the rebuilt shard differs from the one other devices build.
/// </summary>
/// <remarks>
/// Held versions name identifiers of the epoch they were read in. After a ChangeProtection that re-IDs the vault, replace the
/// held versions with the rebuilt shards of the new epoch; never map the old ones.
/// </remarks>
public sealed record HeldShardVersion
{
    /// <summary>Initializes a new instance of the <see cref="HeldShardVersion"/> class.</summary>
    /// <param name="changeId">The change identifier of that version.</param>
    /// <param name="entries">Its entries. Entries that belong to another shard are ignored.</param>
    /// <param name="lamport">Its Lamport value, 1 to 2^62.</param>
    /// <param name="deviceId">Its <c>DeviceId</c>.</param>
    /// <param name="changedAt">Its <c>ChangedAt</c> time stamp.</param>
    /// <exception cref="ArgumentNullException"><paramref name="entries"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="lamport"/> is outside 1 to 2^62.</exception>
    public HeldShardVersion(Id16 changeId, IReadOnlyList<DeletedEntry> entries, long lamport, Id16 deviceId, VaultTimestamp changedAt)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (lamport < 1 || lamport > FormatLimits.MaxLamport)
        {
            throw new ArgumentOutOfRangeException(nameof(lamport), lamport, "A Lamport value is 1 to 2^62.");
        }

        ChangeId = changeId;
        Entries = entries;
        Lamport = lamport;
        DeviceId = deviceId;
        ChangedAt = changedAt;
    }

    /// <summary>Gets the change identifier of that version.</summary>
    public Id16 ChangeId { get; }

    /// <summary>Gets its entries. Entries that belong to another shard are ignored.</summary>
    public IReadOnlyList<DeletedEntry> Entries { get; }

    /// <summary>Gets its Lamport value, 1 to 2^62.</summary>
    public long Lamport { get; }

    /// <summary>Gets its <c>DeviceId</c>.</summary>
    public Id16 DeviceId { get; }

    /// <summary>Gets its <c>ChangedAt</c> time stamp.</summary>
    public VaultTimestamp ChangedAt { get; }
}
