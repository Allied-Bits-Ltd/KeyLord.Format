// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Trust;

using KeyLord.Format.KeyBlocks;

/// <summary>
/// What a device has pinned for one vault in its trust store (spec 9.3, "Normative contents"). The library never stores it: an
/// application keeps it, integrity-protected, and passes it to <see cref="TrustPolicy.Classify"/> before any unlock.
/// </summary>
/// <param name="VaultId">The vault identifier the entry is kept under.</param>
/// <param name="Fingerprint">The 30-byte vault fingerprint (spec 6.6), computed from <paramref name="Genesis"/>.</param>
/// <param name="Genesis">The genesis link the fingerprint was computed from.</param>
/// <param name="Head">The link of the newest accepted epoch.</param>
/// <param name="HeadKeyBlockId">The KeyBlockId of the newest accepted epoch.</param>
/// <param name="LineageDigest">The lineage digest up to <paramref name="Head"/>, as <see cref="KeyBlocks.LineageDigest.Compute"/> returns it.</param>
/// <param name="PinnedAt">When the head was pinned; a later accept of the same head keeps it.</param>
/// <param name="LastCurrent">When this device last confirmed that its head was current: a Known open, or a sync that found no newer key block.</param>
/// <param name="EpochLog">When each accepted epoch was accepted, for the rate rule.</param>
/// <param name="Slots">The slots of the head; their <c>SlotId</c>s are expected to be unique (when not, the first one is compared).</param>
/// <param name="Revoked">The identities removed at some epoch, with that epoch.</param>
/// <param name="DeviceStates">The highest device-state <c>Counter</c> seen from each device.</param>
/// <param name="DeviceId">This device's identifier for this vault.</param>
/// <param name="UnlockedSlots">Every passphrase slot this device has unlocked with; with <paramref name="LastSlot"/>, the slots whose change blocks.</param>
/// <param name="LastSlot">The passphrase slot this device used last; null when none.</param>
/// <param name="MaxRevision">The highest manifest revision seen; informational.</param>
public sealed record TrustEntry(
    Id16 VaultId,
    ReadOnlyMemory<byte> Fingerprint,
    LinkIdentity Genesis,
    LinkIdentity Head,
    Id16 HeadKeyBlockId,
    ReadOnlyMemory<byte> LineageDigest,
    VaultTimestamp PinnedAt,
    VaultTimestamp LastCurrent,
    IReadOnlyList<EpochAcceptance> EpochLog,
    IReadOnlyList<PinnedSlot> Slots,
    IReadOnlyList<RevokedIdentity> Revoked,
    IReadOnlyDictionary<Id16, long> DeviceStates,
    Id16 DeviceId,
    IReadOnlyList<Id16> UnlockedSlots,
    Id16? LastSlot,
    long MaxRevision);

/// <summary>
/// One slot of a pinned head (spec 9.3, <c>slots</c>). It carries no verified identity yet (certificate, SPKI or OpenPGP
/// fingerprint), so <see cref="TrustPolicy.Classify"/> matches passphrase slots by <c>SlotId</c> and type and reports every
/// non-passphrase slot of a file as added until such identities are pinned and compared.
/// </summary>
/// <param name="SlotId">The slot identifier.</param>
/// <param name="SlotType">The slot type.</param>
/// <param name="SlotContext">The 32-byte SlotContext (spec 6.2a), pinned as is; null when the slot has none.</param>
/// <param name="Kdf">The Argon2id parameters of a passphrase slot; null otherwise.</param>
/// <param name="KdfSalt">The salt of a passphrase slot; null otherwise.</param>
/// <param name="Hint">The hint of a passphrase slot exactly as stored (raw, never shown); null without a hint and for other slots.</param>
/// <param name="Label">The slot's label from the epoch recipients; null without one.</param>
public sealed record PinnedSlot(
    Id16 SlotId,
    long SlotType,
    ReadOnlyMemory<byte>? SlotContext,
    KdfParameters? Kdf,
    ReadOnlyMemory<byte>? KdfSalt,
    string? Hint,
    string? Label)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("SlotId = ").Append(SlotId).Append(", SlotType = ").Append(SlotType).Append(", HintLength = ").Append(Hint?.Length ?? 0).Append(", LabelLength = ").Append(Label?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822
}

/// <summary>When an epoch was accepted (spec 9.3, <c>epoch_log</c>).</summary>
/// <param name="Epoch">The accepted epoch.</param>
/// <param name="AcceptedAt">When it was accepted.</param>
public sealed record EpochAcceptance(uint Epoch, VaultTimestamp AcceptedAt);

/// <summary>An identity removed at some epoch (spec 9.3, <c>revoked</c>); the identity is the (<c>SlotId</c>, <c>SlotType</c>) pair.</summary>
/// <param name="SlotId">The slot identifier of the removed identity.</param>
/// <param name="SlotType">Its slot type.</param>
/// <param name="Epoch">The epoch that removed it.</param>
public sealed record RevokedIdentity(Id16 SlotId, long SlotType, uint Epoch);
