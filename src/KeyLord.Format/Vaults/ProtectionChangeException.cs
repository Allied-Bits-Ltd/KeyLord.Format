// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>Why a ChangeProtection was refused.</summary>
public enum ProtectionRefusal
{
    /// <summary>
    /// The vault was read after a pinned head or from a previously verified key block and its lineage has not been fully verified
    /// on this instance; call <see cref="UnlockedVault.VerifyLineage"/> first.
    /// </summary>
    LineageNotVerified,

    /// <summary>The vault has reached epoch 1,024, the last one; it must be re-founded.</summary>
    EpochCapReached,

    /// <summary>
    /// The core holds a slot this library cannot rebuild (an X.509, device key or OpenPGP slot, a slot of an unknown type, a
    /// malformed slot, or a slot with elements this library does not understand) that is not listed in
    /// <see cref="ProtectionChange.RemoveUnsupportedSlots"/>. The refusal names the first
    /// such slot in slot order.
    /// </summary>
    UnsupportedSlots,

    /// <summary>
    /// A slot identifier in <see cref="ProtectionChange.Keep"/> or <see cref="ProtectionChange.RemoveUnsupportedSlots"/> is not
    /// in the core or is listed twice, or a kept slot is not a passphrase slot. The refusal names it.
    /// </summary>
    UnknownSlot,

    /// <summary>
    /// The current passphrase given for a kept slot does not unwrap it, or the slot cannot be used (its key derivation function
    /// or parameters are outside the reader bounds). The refusal names the slot; no later slot was tried.
    /// </summary>
    WrongPassphrase,

    /// <summary>The change would leave no slot.</summary>
    NoSlotsLeft,

    /// <summary>The change would leave more than 32 slots.</summary>
    TooManySlots,

    /// <summary>
    /// Quarantined content objects failed authentication, so they cannot be resealed; delete them with
    /// <see cref="ProtectionChange.DeleteUnreadableQuarantined"/>. The refusal lists them.
    /// </summary>
    UnreadableQuarantined,

    /// <summary>The new file would hold more objects than a vault may (500,000), the writer's state and the new recipients object included.</summary>
    TooManyObjects,
}

/// <summary>A ChangeProtection was refused before anything was written; the vault is unchanged and stays usable.</summary>
#pragma warning disable RCS1194 // The constructor shape is part of the public contract.
public sealed class ProtectionChangeException : InvalidOperationException
#pragma warning restore RCS1194
{
    /// <summary>Initializes a new instance of the <see cref="ProtectionChangeException"/> class.</summary>
    /// <param name="reason">Why the change was refused.</param>
    /// <param name="slotId">The slot the refusal concerns, if any.</param>
    /// <param name="objectIds">The objects the refusal concerns, if any.</param>
    public ProtectionChangeException(ProtectionRefusal reason, Id16? slotId = null, IReadOnlyList<Id16>? objectIds = null)
        : base(MessageFor(reason))
    {
        Reason = reason;
        SlotId = slotId;
        ObjectIds = objectIds?.ToArray() ?? [];
    }

    /// <summary>Gets why the change was refused.</summary>
    public ProtectionRefusal Reason { get; }

    /// <summary>Gets the slot the refusal concerns, if any.</summary>
    public Id16? SlotId { get; }

    /// <summary>Gets the objects the refusal concerns; empty when it concerns none.</summary>
    public IReadOnlyList<Id16> ObjectIds { get; }

    private static string MessageFor(ProtectionRefusal reason) => reason switch
    {
        ProtectionRefusal.LineageNotVerified => "The lineage has not been fully verified; call VerifyLineage first.",
        ProtectionRefusal.EpochCapReached => "The vault has reached its last epoch and must be re-founded.",
        ProtectionRefusal.UnsupportedSlots => "The vault has slots that cannot be rebuilt; remove them explicitly.",
        ProtectionRefusal.UnknownSlot => "A slot is not in the vault, is listed twice, or is not a passphrase slot.",
        ProtectionRefusal.WrongPassphrase => "The current passphrase of a kept slot is wrong.",
        ProtectionRefusal.NoSlotsLeft => "A vault needs at least one slot.",
        ProtectionRefusal.TooManySlots => "A vault holds at most 32 slots.",
        ProtectionRefusal.UnreadableQuarantined => "Quarantined objects that cannot be read must be deleted first.",
        ProtectionRefusal.TooManyObjects => "The new file would hold more than 500,000 objects.",
        _ => "The protection change was refused.",
    };
}
