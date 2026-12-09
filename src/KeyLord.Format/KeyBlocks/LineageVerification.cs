// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>How much of a lineage's signatures were verified.</summary>
public enum LineageVerification
{
    /// <summary>Every link signature was verified.</summary>
    Full,

    /// <summary>The links up to the pinned head are identical to the pinned ones; only the links after it were verified.</summary>
    AfterPin,

    /// <summary>The key block is byte-identical to one that was fully verified before; no signature was verified now.</summary>
    PreviouslyVerified,
}
