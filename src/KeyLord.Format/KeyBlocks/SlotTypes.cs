// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>The slot types that format version 4.0 defines.</summary>
public static class SlotTypes
{
    /// <summary>A passphrase slot.</summary>
    public const long Passphrase = 1;

    /// <summary>An X.509 certificate slot.</summary>
    public const long X509 = 2;

    /// <summary>A device key slot.</summary>
    public const long DeviceKey = 3;

    /// <summary>An OpenPGP key slot.</summary>
    public const long OpenPgp = 4;

    /// <summary>Returns whether the slot type is one that format version 4.0 defines.</summary>
    /// <param name="slotType">The slot type.</param>
    /// <returns>True for types 1 to 4.</returns>
    public static bool IsKnown(long slotType) => slotType is >= Passphrase and <= OpenPgp;
}
