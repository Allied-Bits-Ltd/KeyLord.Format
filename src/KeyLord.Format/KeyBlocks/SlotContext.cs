// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using System.Security.Cryptography;

/// <summary>Computes the slot context that binds a slot to its vault, epoch and core.</summary>
public static class SlotContext
{
    /// <summary>
    /// Computes SHA-256(<c>"KLS4"</c> || u8(4) || vault_id || u32(Epoch) || EpochVerifyKey || SlotId || u64(SlotType) || PublicSlotData).
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="epoch">The epoch of the core that holds the slot.</param>
    /// <param name="evk">The 2,049-byte epoch verify key of that core.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>The 32-byte slot context.</returns>
    /// <exception cref="InvalidOperationException">The slot has no public slot data (unknown or malformed type).</exception>
    public static byte[] Compute(Id16 vaultId, uint epoch, ReadOnlySpan<byte> evk, Slot slot)
    {
        ArgumentNullException.ThrowIfNull(slot);
        if (evk.Length != FormatLimits.EpochVerifyKeyLength)
        {
            throw new ArgumentException("The epoch verify key must be 2,049 bytes.", nameof(evk));
        }

        var publicSlotData = slot.PublicSlotData()
            ?? throw new InvalidOperationException("The slot has no public slot data.");
        using var builder = new ByteBuilder(64 + FormatLimits.EpochVerifyKeyLength + publicSlotData.Length);
        builder.AppendAscii("KLS4");
        builder.AppendU8(VaultHeader.FormatMajor);
        builder.AppendId(vaultId);
        builder.AppendU32(epoch);
        builder.Append(evk);
        builder.AppendId(slot.SlotId);
        builder.AppendU64(unchecked((ulong)slot.SlotType));
        builder.Append(publicSlotData);
        return SHA256.HashData(builder.AsSpan());
    }
}
