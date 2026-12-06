// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>
/// Writer checks that test vaults and published vectors may skip. Every public API path uses <see cref="None"/>.
/// </summary>
[Flags]
internal enum WriterCheckBypass
{
    /// <summary>Every check applies.</summary>
    None = 0,

    /// <summary>Allow Argon2id parameters below the writer minimum (the reader bounds still apply).</summary>
    KdfMinimum = 1,

    /// <summary>Allow a hint that breaks the hint rules.</summary>
    HintRules = 2,
}
