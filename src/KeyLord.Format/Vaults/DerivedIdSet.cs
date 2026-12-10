// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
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
    /// <param name="keys">The keys of the vault's current epoch.</param>
    /// <param name="vault">
    /// The vault. The known devices are the devices of its valid states and their <c>Merged</c> entries, and the device of every
    /// quarantined object that authenticated and sits at the state identifier of the device its readable <c>ObjectInfo</c>
    /// names (for example a state quarantined for its counter), whatever its Kind.
    /// </param>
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

        devices.UnionWith(QuarantinedStateDevices(keys, vault));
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

    private static List<Id16> QuarantinedStateDevices(VaultKeys keys, UnlockedVault vault)
    {
        var devices = new List<Id16>();
        foreach (var quarantined in vault.Quarantined)
        {
            if (!quarantined.AuthenticationPassed)
            {
                continue;
            }

            var opened = quarantined.Sealed.TryUnseal(keys, out var plaintext);
            try
            {
                if (opened
                    && ShardSalvage.DeviceId(plaintext) is { } device
                    && keys.DerivedId(DerivedIdLabels.DeviceState(device)) == quarantined.ObjectId)
                {
                    devices.Add(device);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        return devices;
    }
}
