// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>The Argon2id cost parameters of a passphrase slot.</summary>
/// <param name="MemoryKiB">The memory cost in KiB (m).</param>
/// <param name="Iterations">The number of passes (t).</param>
/// <param name="Parallelism">The degree of parallelism (p).</param>
public sealed record KdfParameters(long MemoryKiB, long Iterations, long Parallelism)
{
    /// <summary>Gets the parameters writers use by default: m = 262,144 KiB, t = 3, p = 1.</summary>
    public static KdfParameters Default { get; } = new(262_144, 3, 1);

    /// <summary>Gets the weakest parameters a writer may use: m = 65,536 KiB, t = 3, p = 1.</summary>
    public static KdfParameters WriterMinimum { get; } = new(65_536, 3, 1);

    /// <summary>Gets a value indicating whether a reader may use these parameters: m 19,456-2,097,152 KiB, t 2-10, p 1-4.</summary>
    public bool IsWithinReaderBounds =>
        MemoryKiB is >= 19_456 and <= 2_097_152
        && Iterations is >= 2 and <= 10
        && Parallelism is >= 1 and <= 4;

    /// <summary>Gets a value indicating whether a writer may use these parameters: within the reader bounds, with m >= 65,536 KiB and t >= 3.</summary>
    public bool IsAllowedForWriters =>
        IsWithinReaderBounds
        && MemoryKiB >= WriterMinimum.MemoryKiB
        && Iterations >= WriterMinimum.Iterations;
}
