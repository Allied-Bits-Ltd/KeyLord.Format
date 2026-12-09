// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>Why an object was repaired.</summary>
public enum RepairCause
{
    /// <summary>The object was quarantined: it did not authenticate or decode.</summary>
    Quarantined,

    /// <summary>The object held more unknown data than a device-owned object may.</summary>
    UnknownDataTooLarge,

    /// <summary>An object of another Kind sat at the identifier.</summary>
    OtherKind,
}
