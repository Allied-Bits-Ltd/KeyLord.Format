// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>A repair a save made to a device-owned object.</summary>
/// <param name="ObjectId">The identifier of the repaired object.</param>
/// <param name="Target">What was repaired.</param>
/// <param name="Cause">Why it was repaired.</param>
public sealed record RepairNotice(Id16 ObjectId, RepairTarget Target, RepairCause Cause)
{
    /// <summary>Gets the number of entries salvaged from the damaged object.</summary>
    public int SalvagedEntries { get; init; }
}
