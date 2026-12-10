// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Trust;

using KeyLord.Format.Vaults;

/// <summary>The result of <see cref="TrustPolicy.Classify"/> (spec 9.3, "Pre-unlock decision"); <see cref="TrustPolicy.Classify"/> returns read-only lists.</summary>
/// <param name="Case">The trust case.</param>
/// <param name="Blocking">
/// The blocking conditions, in the declaration order of <see cref="BlockingReason"/>, each at most once; only an Extended verdict has any.
/// </param>
/// <param name="AddedSlots">
/// The file's slots that match no pinned slot by <c>SlotId</c> and type, plus every non-passphrase slot (no verified identity is
/// pinned to compare), in the file's slot order; Extended only.
/// </param>
/// <param name="RemovedSlots">The pinned slots with no file slot of the same <c>SlotId</c> and type, in pinned order; Extended only.</param>
/// <param name="ChangedSlots">The passphrase slots kept under the same <c>SlotId</c> with a different salt, parameters or raw hint, in the file's slot order; Extended only.</param>
/// <param name="EpochsSpanned">The file's epoch minus the pinned head's epoch; 0 unless Extended.</param>
public sealed record TrustVerdict(
    TrustCase Case,
    IReadOnlyList<BlockingReason> Blocking,
    IReadOnlyList<SlotSummary> AddedSlots,
    IReadOnlyList<PinnedSlot> RemovedSlots,
    IReadOnlyList<ChangedSlot> ChangedSlots,
    uint EpochsSpanned)
{
    /// <summary>Gets a value indicating whether the verdict needs explicit user confirmation before automatic unlock, saving or merging.</summary>
    public bool IsBlocking => Blocking.Count > 0;

    /// <summary>
    /// Gets a value indicating whether an automatic unlock (spec 9.1 step 4) is allowed: only for <see cref="TrustCase.Known"/>.
    /// The library writes passphrase slots only, which never unlock automatically after an Extended change; when device and X.509
    /// slots are added, a non-blocking Extended verdict will also allow them.
    /// </summary>
    public bool AllowsAutomaticUnlock => Case == TrustCase.Known;
}

/// <summary>The pre-unlock trust case of a key block against a pinned entry (spec 9.1 step 3, spec 9.3).</summary>
public enum TrustCase
{
    /// <summary>The file's last link equals the pinned head and the genesis is equal: a normal open.</summary>
    Known,

    /// <summary>The file's lineage continues the pinned head; it may need the user's confirmation (<see cref="TrustVerdict.Blocking"/>).</summary>
    Extended,

    /// <summary>No entry for the vault: trust on first use, after a user-initiated unlock.</summary>
    Unknown,

    /// <summary>The file is older than the pinned head, its link at the head's epoch differs, or its genesis differs: open only as a read-only archive.</summary>
    ForkOrRollback,
}

/// <summary>Why an Extended key block needs explicit user confirmation (spec 9.3, "Extended handling").</summary>
public enum BlockingReason
{
    /// <summary>A slot whose <c>SlotId</c> is not pinned was added.</summary>
    AddedIdentity,

    /// <summary>An added identity (<c>SlotId</c> and <c>SlotType</c>) is listed as revoked.</summary>
    ReAddedIdentity,

    /// <summary>The change spans more than 3 epochs at once.</summary>
    TooManyEpochsAtOnce,

    /// <summary>The epochs accepted in the last 30 days, plus the epochs spanned, come to more than 10.</summary>
    TooManyEpochsIn30Days,

    /// <summary>The head was last confirmed current more than 30 days ago.</summary>
    NotCurrentFor30Days,

    /// <summary>A passphrase slot this device has unlocked with (<c>UnlockedSlots</c> or <c>LastSlot</c>) changed its salt, parameters or hint.</summary>
    ChangedOwnSlot,

    /// <summary>
    /// The file holds this device's own device-state counter higher than the trust store records, or the store records none:
    /// the store is stale. Known only after the unlock.
    /// </summary>
    StaleTrustStore,
}

/// <summary>A pinned slot that the file keeps under the same <c>SlotId</c> but with other public data (spec 9.3).</summary>
/// <param name="SlotId">The slot identifier.</param>
/// <param name="SaltChanged">Whether the salt changed.</param>
/// <param name="ParametersChanged">Whether the Argon2id parameters changed.</param>
/// <param name="HintChanged">Whether the raw hint changed, compared ordinally.</param>
public sealed record ChangedSlot(Id16 SlotId, bool SaltChanged, bool ParametersChanged, bool HintChanged);
