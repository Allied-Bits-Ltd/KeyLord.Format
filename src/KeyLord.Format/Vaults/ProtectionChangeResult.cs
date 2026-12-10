// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>The outcome of a ChangeProtection: the vault in its new epoch and what was done.</summary>
/// <param name="Vault">The vault read back from the written file, unlocked in the new epoch. The caller disposes it.</param>
/// <param name="Report">What the change did, for the trust store and the alerts the application shows.</param>
public sealed record ProtectionChangeResult(UnlockedVault Vault, ProtectionChangeReport Report);

/// <summary>What happened to the unsigned unknown elements of the key block at a ChangeProtection.</summary>
public enum KeyBlockUnknownsOutcome
{
    /// <summary>The key block held no unknown elements at its root, in its <c>Lineage</c> container or in its links.</summary>
    None,

    /// <summary>They were carried into the new key block unchanged.</summary>
    Carried,

    /// <summary>They were dropped on request (<see cref="ProtectionChange.PurgeKeyBlockUnknowns"/>).</summary>
    Purged,

    /// <summary>
    /// They were dropped because they exceeded 64 KiB or the new key block with them would exceed its size limit. This is an
    /// alert: data that a newer application wrote is lost.
    /// </summary>
    DroppedOverLimit,
}

/// <summary>
/// A quarantined object at a derived identifier of the old epoch that a ChangeProtection dropped with that identifier, without
/// consent and without entering it in the deleted set. Each one is an integrity alert naming the object.
/// </summary>
/// <param name="ObjectId">The object identifier in the old epoch.</param>
/// <param name="ChangeId">The change identifier of the dropped version.</param>
/// <param name="AuthenticationPassed">Whether the object authenticated before it failed a later check.</param>
public sealed record DroppedQuarantined(Id16 ObjectId, Id16 ChangeId, bool AuthenticationPassed);

/// <summary>What a ChangeProtection did. A report exists only after the write, and the atomic replace where there is one, succeeded.</summary>
/// <param name="Epoch">The new epoch.</param>
/// <param name="ReId">Whether the new epoch re-IDs the vault.</param>
/// <param name="NearEpochCap">
/// Whether the new epoch is 950 or higher: the application warns that the vault approaches the last epoch (1,024), after which
/// it must be re-founded.
/// </param>
/// <param name="AddedSlots">The identifiers of the slots added, in the order of <see cref="ProtectionChange.Add"/>.</param>
/// <param name="RemovedSlots">The identifiers of the slots of the old core that the new core does not have, in slot order.</param>
/// <param name="ChangedSlots">
/// The kept slots whose salt, parameters or hint changed. Every kept slot below the writer minimum is raised, so it is listed
/// here; for a slot in the trust store's <c>last_slot</c>, the notice says its parameters were raised, never that its
/// passphrase is unchanged.
/// </param>
/// <param name="Save">
/// What was written and seen, as for a save: the head and key block of the new epoch, the new versions written (the epoch
/// recipients, this device's state and repaired or extended deleted-set shards, under their new identifiers; under re-ID also
/// the re-ID key history and the rebuilt shards), every object of the new file, and the repairs made. Repairs name the damaged
/// objects by their identifiers in the old epoch; under re-ID, the live objects that salvaged entries name are given by their
/// new identifiers.
/// </param>
public sealed record ProtectionChangeReport(
    uint Epoch,
    bool ReId,
    bool NearEpochCap,
    IReadOnlyList<Id16> AddedSlots,
    IReadOnlyList<Id16> RemovedSlots,
    IReadOnlyList<Id16> ChangedSlots,
    SaveReport Save)
{
    /// <summary>
    /// Gets the renaming of object identifiers by a re-ID (old to new) for every object carried into the new file: content
    /// objects and authenticated quarantined objects through the mapping, other devices' states to their new derived
    /// identifiers. Objects rebuilt or written anew (this device's state, the shards, the epoch recipients and the re-ID key
    /// history) and dropped objects are not listed. Empty when the change does not re-ID.
    /// </summary>
    /// <remarks>
    /// This map is exactly the correspondence that the re-ID hides from removed members. Use it only to update device-local
    /// state (seen change identifiers, pending edits, UI state, the undo of a re-ID); never persist it beyond that state,
    /// never sync, transmit or log it, and drop it once the update is done. The identifiers are not secret on their own, so they
    /// cannot be wiped as key material can; the caller should clear its references.
    /// </remarks>
    public IReadOnlyDictionary<Id16, Id16> ObjectIdMap { get; init; } = new Dictionary<Id16, Id16>();

    /// <summary>
    /// Gets the renaming of change identifiers by a re-ID (old to new) for the head of every object in
    /// <see cref="ObjectIdMap"/>. Other change identifiers (ancestors, seen changes) map through
    /// <see cref="UnlockedVault.ReIdMapFor"/>. Empty when the change does not re-ID.
    /// </summary>
    /// <remarks>The same rules as for <see cref="ObjectIdMap"/> apply: device-local updates only, never persisted, synced or logged.</remarks>
    public IReadOnlyDictionary<Id16, Id16> ChangeIdMap { get; init; } = new Dictionary<Id16, Id16>();

    /// <summary>
    /// Gets a value indicating whether the backup file named in the write options now holds a copy of the new file. False when
    /// no backup path was given or when replacing the backup failed; the vault file itself was written either way.
    /// </summary>
    public bool BackupReplaced { get; init; }

    /// <summary>Gets what happened to the unsigned unknown elements of the key block.</summary>
    public KeyBlockUnknownsOutcome KeyBlockUnknowns { get; init; }

    /// <summary>Gets the quarantined objects at derived identifiers of the old epoch that were dropped; each is an integrity alert.</summary>
    public IReadOnlyList<DroppedQuarantined> DroppedDerivedIdQuarantined { get; init; } = [];
}
