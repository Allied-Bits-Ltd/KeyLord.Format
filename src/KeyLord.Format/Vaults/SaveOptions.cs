// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Catalog;

/// <summary>Device-local state that a save takes into account.</summary>
/// <param name="HighestSeenLamport">
/// Returns the highest Lamport value of any version of an object that this device has seen, including versions it rejected as
/// replays; null when the device has no record beyond the stored version. When this delegate is null or returns null, the
/// stored version's Lamport value is used.
/// </param>
/// <param name="DeviceStateGoneSince">
/// Returns the device-local time at which this device first noticed the state of another device missing; null when it has no
/// such record. A <c>Merged</c> entry for a device whose state is not in the vault is pruned once that time is at least 180
/// days ago. When this delegate is null or returns null, the entry is kept and the device is listed in
/// <see cref="SaveReport.DevicesNoticedAbsent"/>; the caller then stores the save time as its first-noticed time. The caller
/// clears its record when the state is present in the vault again.
/// </param>
public sealed record SaveOptions(
    Func<Id16, long?>? HighestSeenLamport = null,
    Func<Id16, DateTimeOffset?>? DeviceStateGoneSince = null)
{
    /// <summary>
    /// Gets a function that returns the last valid version of a deleted-set shard that this device holds outside the file (for
    /// example from an earlier copy or a sync cache), by shard number; null when it holds none. A save that repairs a damaged
    /// shard keeps the entries of that version and names its change in the new version's ancestors. When this property is null,
    /// no such version is used. The version must carry its own clock values (see <see cref="HeldShardVersion"/>). After a
    /// ChangeProtection that re-IDs the vault, the held versions belong to the old epoch: replace them with the new epoch's
    /// rebuilt shards instead of mapping them.
    /// </summary>
    public Func<byte, HeldShardVersion?>? LastValidShard { get; init; }

    /// <summary>
    /// Gets the highest <c>Counter</c> of this device's own state that the trust store records; null when it records none.
    /// Every save writes a <c>Counter</c> one above the higher of this value and the counter of the valid version of the state in
    /// the file, so a removed or rolled-back state never lowers it; at 2^62 it stays there and
    /// <see cref="SaveReport.OwnCounterAtCap"/> is set. The <c>Counter</c> of a quarantined version is never used.
    /// </summary>
    public long? OwnLastCounter { get; init; }

    /// <summary>
    /// Gets the change identifier of the last version of this device's own state that the trust store records; null when it
    /// records none. A repaired state names it in its ancestors, after the damaged version; a state written because the file
    /// holds none names it as its only ancestor.
    /// </summary>
    public Id16? OwnLastStateChangeId { get; init; }

    /// <summary>
    /// Gets the card catalog whose field registry decides which record fields keep history and which hold key material; null means
    /// <see cref="CardCatalog.Default"/>.
    /// </summary>
    public CardCatalog? Catalog { get; init; }
}
