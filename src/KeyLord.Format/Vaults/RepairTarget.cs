// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>The device-owned object a repair rewrote.</summary>
public enum RepairTarget
{
    /// <summary>The writing device's own device state.</summary>
    OwnDeviceState,

    /// <summary>A shard of the deleted set.</summary>
    DeletedSetShard,
}
