// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Crypto;

/// <summary>The identifiers of the objects whose identifier is derived from the epoch.</summary>
internal static class DerivedIds
{
    /// <summary>Returns the identifier of a deleted-set shard.</summary>
    /// <param name="keys">The keys of the epoch.</param>
    /// <param name="shard">The shard, the first byte of the identifiers it holds.</param>
    /// <returns>The identifier.</returns>
    public static Id16 DeletedShard(VaultKeys keys, byte shard) => Derive(keys, DerivedIdLabels.DeletedShard(shard));

    /// <summary>Returns the identifier of the state object of a device.</summary>
    /// <param name="keys">The keys of the epoch.</param>
    /// <param name="deviceId">The device.</param>
    /// <returns>The identifier.</returns>
    public static Id16 DeviceState(VaultKeys keys, Id16 deviceId) => Derive(keys, DerivedIdLabels.DeviceState(deviceId));

    /// <summary>Returns the identifier of the epoch-recipients object.</summary>
    /// <param name="keys">The keys of the epoch.</param>
    /// <returns>The identifier.</returns>
    public static Id16 EpochRecipients(VaultKeys keys) => Derive(keys, DerivedIdLabels.EpochRecipients);

    /// <summary>Returns the identifier of the re-identification key history.</summary>
    /// <param name="keys">The keys of the epoch.</param>
    /// <returns>The identifier.</returns>
    public static Id16 ReIdKeyHistory(VaultKeys keys) => Derive(keys, DerivedIdLabels.ReIdKeyHistory);

    private static Id16 Derive(VaultKeys keys, byte[] label)
    {
        ArgumentNullException.ThrowIfNull(keys);
        return keys.DerivedId(label);
    }
}
