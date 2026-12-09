// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>What slot code needs to wrap the vault data key for a core that is being built.</summary>
/// <param name="VaultId">The vault identifier.</param>
/// <param name="Epoch">The epoch of the core.</param>
/// <param name="EpochVerifyKey">The 2,049-byte epoch verify key of the core.</param>
/// <param name="Vdk">
/// The vault data key, borrowed from the caller of the builder. Slot code reads it through its span; it never copies it
/// into unpinned memory and never disposes it.
/// </param>
internal sealed record SlotBuildContext(Id16 VaultId, uint Epoch, ReadOnlyMemory<byte> EpochVerifyKey, SecretBuffer Vdk);
