// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Text;

/// <summary>
/// What a trust store needs from a key block before any unlock: the vault and epoch identity, the validated lineage and the
/// public slot data. Everything here is public metadata; it holds no secret.
/// </summary>
public sealed class KeyBlockSummary
{
    /// <summary>Initializes a new instance of the <see cref="KeyBlockSummary"/> class from a key block whose lineage was validated.</summary>
    /// <param name="header">The header.</param>
    /// <param name="headerBytes">The 32 encoded header bytes.</param>
    /// <param name="keyBlockBytes">The encoded key block.</param>
    /// <param name="keyBlock">The parsed key block.</param>
    /// <param name="verification">How much of the lineage was verified.</param>
    internal KeyBlockSummary(VaultHeader header, byte[] headerBytes, byte[] keyBlockBytes, KeyBlock keyBlock, LineageVerification verification)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(headerBytes);
        ArgumentNullException.ThrowIfNull(keyBlockBytes);
        ArgumentNullException.ThrowIfNull(keyBlock);
        using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            hash.AppendData(headerBytes);
            hash.AppendData(keyBlockBytes);
            KeyBlockDigest = hash.GetHashAndReset();
        }

        LineageVerification = verification;
        var core = keyBlock.Core;
        VaultId = header.VaultId;
        FormatMinor = header.FormatMinor;
        Epoch = core.Epoch;
        Created = core.Created;
        CoreDigest = keyBlock.CoreDigest;
        EpochVerifyKey = core.EpochVerifyKey.ToArray();
        KeyBlockId = keyBlock.KeyBlockId;
        Links = keyBlock.Lineage.ToArray();
        ReIdEpochs = Links.Where(static l => l.ReId).Select(static l => l.Epoch).ToArray();
        ReId = core.ReId;
        HasAttribution = keyBlock.Attribution is not null;
        UnsignedUnknownElements = keyBlock.UnsignedUnknownElements;
        UnsignedUnknownBytes = keyBlock.UnsignedUnknownBytes;
        Slots = core.Slots.Select(s => Summarize(header.VaultId, core.Epoch, core.EpochVerifyKey.Span, s)).ToArray();
    }

    /// <summary>Gets the vault identifier.</summary>
    public Id16 VaultId { get; }

    /// <summary>Gets the <c>format_minor</c> of the header.</summary>
    public byte FormatMinor { get; }

    /// <summary>Gets the epoch of the core.</summary>
    public uint Epoch { get; }

    /// <summary>Gets when the core was created.</summary>
    public VaultTimestamp Created { get; }

    /// <summary>
    /// Gets SHA-256 of the 32 header bytes followed by the key block bytes. A trust store keeps it to recognise a key block that
    /// it has fully verified before (<see cref="LineagePin.VerifiedKeyBlockDigest"/>).
    /// </summary>
    public ReadOnlyMemory<byte> KeyBlockDigest { get; }

    /// <summary>Gets how much of the lineage was verified when the file was read.</summary>
    public LineageVerification LineageVerification { get; }

    /// <summary>Gets the digest of the core.</summary>
    public ReadOnlyMemory<byte> CoreDigest { get; }

    /// <summary>Gets the epoch verify key of the core.</summary>
    public ReadOnlyMemory<byte> EpochVerifyKey { get; }

    /// <summary>Gets the KeyBlockId of the epoch.</summary>
    public Id16 KeyBlockId { get; }

    /// <summary>Gets the lineage links in epoch order, from the genesis link to the head.</summary>
    public IReadOnlyList<LineageLink> Links { get; }

    /// <summary>Gets the link of epoch 1.</summary>
    public LineageLink Genesis => Links[0];

    /// <summary>Gets the link of the current epoch.</summary>
    public LineageLink Head => Links[^1];

    /// <summary>Gets the epochs whose links have <c>ReId</c> set, ascending.</summary>
    public IReadOnlyList<uint> ReIdEpochs { get; }

    /// <summary>Gets a value indicating whether the current epoch re-IDed the vault.</summary>
    public bool ReId { get; }

    /// <summary>
    /// Gets a value indicating whether the vault's current epoch is near the epoch cap: <see cref="FormatLimits.EpochCapWarning"/>
    /// (950) or higher, for display. At <see cref="FormatLimits.EpochCap"/> (1,024) no further protection change is possible.
    /// A writer's warning compares the epoch it is about to write (this epoch + 1) instead, so it starts one change earlier.
    /// </summary>
    public bool IsNearEpochCap => Epoch >= FormatLimits.EpochCapWarning;

    /// <summary>Gets a value indicating whether the key block carries an attribution signature.</summary>
    public bool HasAttribution { get; }

    /// <summary>
    /// Gets the ignorable elements anywhere in the key block. A member can add them;
    /// an application can list them (a hidden-data view) and offer to purge them with a protection change.
    /// </summary>
    public IReadOnlyList<KeyBlockUnknownElement> UnsignedUnknownElements { get; }

    /// <summary>Gets the total encoded length of <see cref="UnsignedUnknownElements"/>, headers included.</summary>
    public int UnsignedUnknownBytes { get; }

    /// <summary>Gets the slots of the core, in core order.</summary>
    public IReadOnlyList<SlotSummary> Slots { get; }

    /// <summary>Computes the lineage digest up to a head epoch, as a trust store pins it.</summary>
    /// <param name="headEpoch">The last epoch the digest covers, from 1 to <see cref="Epoch"/>.</param>
    /// <returns>The 32-byte digest.</returns>
    /// <exception cref="ArgumentException">The epoch is outside 1 to <see cref="Epoch"/>.</exception>
    public byte[] ComputeLineageDigest(uint headEpoch) => LineageDigest.Compute(VaultId, Links, headEpoch);

    /// <summary>Computes the vault fingerprint from the vault identifier and the genesis epoch verify key. It runs Argon2id (64 MiB).</summary>
    /// <returns>The fingerprint.</returns>
    public VaultFingerprint ComputeFingerprint() => VaultFingerprint.Compute(VaultId, Genesis.EpochVerifyKey);

    private static SlotSummary Summarize(Id16 vaultId, uint epoch, ReadOnlySpan<byte> evk, Slot slot)
    {
        ReadOnlyMemory<byte>? slotContext = null;
        if (slot.PublicSlotData() is not null)
        {
            slotContext = SlotContext.Compute(vaultId, epoch, evk, slot);
        }

        if (slot is PassphraseSlot passphrase)
        {
            return new SlotSummary(
                slot.SlotId,
                slot.SlotType,
                slotContext,
                passphrase.IsUsable,
                passphrase.Kdf,
                passphrase.KdfSalt.ToArray(),
                passphrase.Hint is null ? null : HintText.ForDisplay(passphrase.Hint),
                passphrase.Hint);
        }

        return new SlotSummary(slot.SlotId, slot.SlotType, slotContext, false, null, null, null, null);
    }
}

/// <summary>The public data of one slot, as a trust store pins it.</summary>
/// <param name="SlotId">The slot identifier.</param>
/// <param name="SlotType">The slot type.</param>
/// <param name="SlotContext">The slot's 32-byte SlotContext, as <see cref="KeyBlocks.SlotContext.Compute"/> returns it and as the trust store pins it; null for slots of an unknown type and malformed slots of a known type.</param>
/// <param name="IsUsable">Whether this reader can unlock with the slot: a passphrase slot within the reader bounds. False for every other slot.</param>
/// <param name="Kdf">The Argon2id parameters of a passphrase slot; null otherwise.</param>
/// <param name="KdfSalt">The salt of a passphrase slot; null otherwise.</param>
/// <param name="DisplayHint">The hint of a passphrase slot, made safe for display; null without a hint and for other slots.</param>
/// <param name="Hint">The hint of a passphrase slot exactly as stored, control and bidirectional characters included, as a trust store pins it; null without a hint and for other slots. Never display it; use <see cref="DisplayHint"/>.</param>
public sealed record SlotSummary(
    Id16 SlotId,
    long SlotType,
    ReadOnlyMemory<byte>? SlotContext,
    bool IsUsable,
    KdfParameters? Kdf,
    ReadOnlyMemory<byte>? KdfSalt,
    string? DisplayHint,
    string? Hint)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("SlotId = ").Append(SlotId).Append(", SlotType = ").Append(SlotType).Append(", IsUsable = ").Append(IsUsable).Append(", DisplayHintLength = ").Append(DisplayHint?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822
}
