// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Crypto;

/// <summary>
/// The identifiers of the current epoch that a reader can derive: the 256 deleted-set shards, the epoch recipients (Kind 8),
/// the re-ID key history (Kind 9) and the device state of every device it knows. An object at one of them is "at a derived
/// identifier" whatever its Kind; such an object is never entered in the deleted set, and a deleted-set entry that names one is
/// ignored.
/// </summary>
internal static class DerivedIdSet
{
    /// <summary>Computes the derived identifiers for a vault as an open vault knows them.</summary>
    /// <param name="keys">The keys of the epoch whose identifiers are wanted.</param>
    /// <param name="vault">The vault; the devices of its states and their <c>Merged</c> entries are the known devices.</param>
    /// <param name="ownDeviceId">The device of the reader.</param>
    /// <returns>The identifiers.</returns>
    internal static IReadOnlySet<Id16> For(VaultKeys keys, UnlockedVault vault, Id16 ownDeviceId)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(vault);
        var devices = new HashSet<Id16> { ownDeviceId };
        foreach (var state in vault.DeviceStates)
        {
            devices.Add(state.DeviceId);
            foreach (var merged in state.State.Merged)
            {
                devices.Add(merged.DeviceId);
            }
        }

        return For(keys, devices);
    }

    /// <summary>Computes the derived identifiers of an epoch for the given devices.</summary>
    /// <param name="keys">The keys of the epoch.</param>
    /// <param name="deviceIds">The known devices.</param>
    /// <returns>The identifiers.</returns>
    internal static IReadOnlySet<Id16> For(VaultKeys keys, IEnumerable<Id16> deviceIds)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(deviceIds);
        using var idKey = keys.IdKey();
        var ids = new HashSet<Id16>
        {
            KeyDerivation.DerivedId(idKey.Span, DerivedIdLabels.EpochRecipients),
            KeyDerivation.DerivedId(idKey.Span, DerivedIdLabels.ReIdKeyHistory),
        };
        for (var shard = 0; shard <= byte.MaxValue; shard++)
        {
            ids.Add(KeyDerivation.DerivedId(idKey.Span, DerivedIdLabels.DeletedShard((byte)shard)));
        }

        foreach (var device in deviceIds)
        {
            ids.Add(KeyDerivation.DerivedId(idKey.Span, DerivedIdLabels.DeviceState(device)));
        }

        return ids;
    }
}
