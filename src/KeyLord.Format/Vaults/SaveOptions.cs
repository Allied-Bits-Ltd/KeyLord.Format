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
    Func<Id16, DateTimeOffset?>? DeviceStateGoneSince = null);
