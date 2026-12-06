// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>Device-local state that a save takes into account.</summary>
/// <param name="HighestSeenLamport">
/// Returns the highest Lamport value of any version of an object that this device has seen, including versions it rejected as
/// replays; null when the device has no record beyond the stored version. When this delegate is null or returns null, the
/// stored version's Lamport value is used.
/// </param>
/// <param name="DeviceStateGoneSince">
/// Returns when this device first found the device state of another device missing; null when it has no record of that. A
/// <c>Merged</c> entry for a device whose state is not in the vault is pruned once that time is at least 180 days ago. When
/// this delegate is null or returns null, the entry is kept.
/// </param>
public sealed record SaveOptions(
    Func<Id16, long?>? HighestSeenLamport = null,
    Func<Id16, DateTimeOffset?>? DeviceStateGoneSince = null);
