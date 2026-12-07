// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

/// <summary>The category of a failure to read or write a vault. These categories are all that is shown to users.</summary>
public enum FormatError
{
    /// <summary>The file uses a format version this reader does not support.</summary>
    UnsupportedVersion = 1,

    /// <summary>No credential presented could open the vault.</summary>
    WrongCredentials = 2,

    /// <summary>Authentication of the data failed: the file was modified or damaged in a detectable way.</summary>
    Tampered = 3,

    /// <summary>The file is structurally invalid.</summary>
    Corrupt = 4,

    /// <summary>A trust rule refused the vault: its key block does not agree with what the trust store pinned (for example, a fork or a rollback).</summary>
    PolicyRefused = 5,
}
