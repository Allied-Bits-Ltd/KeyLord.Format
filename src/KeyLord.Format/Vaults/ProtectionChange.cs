// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.KeyBlocks;

/// <summary>
/// A change to the slot set of a vault (a ChangeProtection): which passphrase slots remain, which are added and which slots
/// of types this library cannot rebuild are removed. Every change creates a new epoch.
/// </summary>
/// <remarks>
/// A passphrase slot that is not listed in <see cref="Keep"/> is removed. Removing any slot re-IDs the vault, so that the
/// removed recipient cannot follow the objects into the new epoch.
/// </remarks>
public sealed record ProtectionChange
{
    /// <summary>
    /// Gets the passphrase slots that remain, each with its current passphrase, which is verified by unwrapping the slot. A
    /// kept slot keeps its identifier, and keeps its salt unless its passphrase or its parameters change. Weak parameters
    /// (inside the reader bounds, below the writer minimum) are raised to <see cref="KdfParameters.Default"/> with a new
    /// salt, since the passphrase is available; they never cause a refusal.
    /// </summary>
    public IReadOnlyList<KeptPassphraseSlot> Keep { get; init; } = [];

    /// <summary>Gets the passphrase slots to add.</summary>
    public IReadOnlyList<PassphraseSlotSpec> Add { get; init; } = [];

    /// <summary>
    /// Gets the slots this library cannot rebuild that the user explicitly removes: X.509, device key and OpenPGP slots, slots
    /// of unknown types, and malformed slots or slots with elements this library does not understand. The change is refused while any such slot is not listed here.
    /// </summary>
    public IReadOnlyList<Id16> RemoveUnsupportedSlots { get; init; } = [];

    /// <summary>
    /// Gets a value indicating whether a passphrase change counts as a removal ("someone else may know the old passphrase"):
    /// when true and a kept slot gets a new passphrase, the vault is re-IDed. A passphrase change alone does not re-ID.
    /// </summary>
    public bool TreatPassphraseChangeAsRemoval { get; init; }

    /// <summary>
    /// Gets a value indicating whether quarantined content objects that failed authentication are deleted. They cannot be
    /// resealed under the new epoch, so the change is refused while they exist unless this is true. Quarantined objects at
    /// the old epoch's derived identifiers never block the change.
    /// </summary>
    public bool DeleteUnreadableQuarantined { get; init; }

    /// <summary>
    /// Gets a value indicating whether the unsigned unknown elements of the key-block root, the <c>Lineage</c> container and
    /// the links are dropped instead of carried into the new key block. Those of the old core, its slots and the old
    /// attribution are never carried.
    /// </summary>
    public bool PurgeKeyBlockUnknowns { get; init; }
}

/// <summary>A passphrase slot that remains after a ChangeProtection.</summary>
/// <param name="SlotId">The identifier of the existing passphrase slot.</param>
/// <param name="CurrentPassphrase">
/// The slot's current passphrase, verified by unwrapping the slot. The caller owns the array and wipes it when it is no longer
/// needed.
/// </param>
#pragma warning disable CA1819 // The passphrases are char arrays so that the caller can wipe them.
public sealed record KeptPassphraseSlot(Id16 SlotId, char[] CurrentPassphrase)
{
    /// <summary>Gets the new passphrase, or null to keep the current one. A new passphrase gets a new salt.</summary>
    public char[]? NewPassphrase { get; init; }
#pragma warning restore CA1819

    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("SlotId = ").Append(SlotId).Append(", CurrentPassphrase = <redacted>, NewPassphrase = <redacted>");
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>
    /// Gets the new Argon2id parameters, or null to keep the current ones unless they are below the writer minimum, which are
    /// raised to <see cref="KdfParameters.Default"/>. New parameters get a new salt.
    /// </summary>
    public KdfParameters? NewKdf { get; init; }

    /// <summary>
    /// Gets the new hint: null keeps the current hint, an empty string removes it. The hint must follow the hint rules
    /// against the slot's passphrase (the new one, else the current one).
    /// </summary>
    public string? NewHint { get; init; }

    /// <summary>
    /// Gets the new label of the slot's epoch-recipients entry (untrusted free text): null keeps the current label, an empty
    /// string removes it.
    /// </summary>
    public string? Label { get; init; }
}
