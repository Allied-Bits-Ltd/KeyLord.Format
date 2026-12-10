// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.KeyBlocks;

/// <summary>
/// What a save wrote and what it saw, for the update of a trust store after the file has been replaced. A report exists only
/// after the write, and the atomic replace where there is one, succeeded.
/// </summary>
/// <param name="Head">The identity of the head link the file was written under.</param>
/// <param name="KeyBlockId">The identifier of the key block the file holds.</param>
/// <param name="SavedAt">The save time.</param>
/// <param name="Written">Every new version the save wrote: records, tombstones, chunks, shards and the device's own state.</param>
/// <param name="Seen">The head (object, change) of every object in the written file, quarantined ones included.</param>
public sealed record SaveReport(
    LinkIdentity Head,
    Id16 KeyBlockId,
    VaultTimestamp SavedAt,
    IReadOnlyList<ObjectChange> Written,
    IReadOnlyList<ObjectChange> Seen)
{
    /// <summary>Gets the repairs the save made to device-owned objects.</summary>
    public IReadOnlyList<RepairNotice> Repairs { get; init; } = [];

    /// <summary>Gets the history lists the save shortened.</summary>
    public IReadOnlyList<HistoryTrim> HistoryTrims { get; init; } = [];

    /// <summary>
    /// Gets the devices whose state is missing and that the caller has no first-noticed time for; the caller stores the save
    /// time for each. Their <c>Merged</c> entries were kept.
    /// </summary>
    public IReadOnlyList<Id16> DevicesNoticedAbsent { get; init; } = [];

    /// <summary>
    /// Gets a value indicating whether this device's counter could not advance because it reached 2^62: the state was written
    /// with the counter at 2^62. This is an integrity alert: the counter of this device no longer shows freshness.
    /// </summary>
    public bool OwnCounterAtCap { get; init; }

    /// <summary>Gets the <c>Counter</c> of this device's state as written; a trust store records it after the file has been replaced.</summary>
    public long OwnCounter { get; init; }

    /// <summary>Gets the change identifier of this device's state as written.</summary>
    public Id16 OwnStateChangeId { get; init; }

    /// <summary>Gets the live objects that salvaged deleted-set entries name.</summary>
    public IReadOnlyList<Id16> LiveObjectsInSalvagedEntries { get; init; } = [];
}
