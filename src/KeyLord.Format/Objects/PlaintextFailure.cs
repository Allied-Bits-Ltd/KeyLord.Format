// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

/// <summary>Why an object plaintext could not be decoded.</summary>
internal enum PlaintextFailure
{
    /// <summary>No failure.</summary>
    None,

    /// <summary>The plaintext is structurally malformed or breaks a schema.</summary>
    Malformed,

    /// <summary>The Lamport value is outside 1 to 2^62.</summary>
    LamportOutOfRange,

    /// <summary>The Kind is zero or negative.</summary>
    InvalidKind,
}
