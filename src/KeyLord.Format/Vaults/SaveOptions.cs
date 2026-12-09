// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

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
    /// no such version is used.
    /// </summary>
    public Func<byte, HeldShardVersion?>? LastValidShard { get; init; }

    /// <summary>
    /// Gets the highest <c>Counter</c> of this device's own state that the trust store records; null when it records none. A
    /// save that repairs the device's own state (quarantined, over the unknown-data limit, or held by an object of another Kind)
    /// writes a <c>Counter</c> above both this value and that of any valid version of the state in the file. The <c>Counter</c>
    /// of a quarantined version is never used.
    /// </summary>
    public long? OwnLastCounter { get; init; }

    /// <summary>
    /// Gets the change identifier of the last version of this device's own state that the trust store records; null when it
    /// records none. A repaired state names it in its ancestors, after the damaged version.
    /// </summary>
    public Id16? OwnLastStateChangeId { get; init; }
}
