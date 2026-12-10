// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Text;

/// <summary>Checks a <see cref="ProtectionChange"/> against an open vault and decides the passphrase slots of the new core.</summary>
internal static class ProtectionPlanner
{
    /// <summary>
    /// Runs the checks of a ChangeProtection in this order, deriving nothing before the third:
    /// <list type="number">
    /// <item>the lineage is fully verified;</item>
    /// <item>the epoch is below the cap;</item>
    /// <item>every slot that is not a well-formed passphrase slot is listed for removal;</item>
    /// <item>every listed slot identifier is in the core and listed once, and every kept slot is a passphrase slot;</item>
    /// <item>the new and changed slots follow the writer rules, and 1 to 32 slots remain (no key derivation);</item>
    /// <item>each kept slot, in the order given, unwraps with its current passphrase to the current data key (one Argon2id run per slot; the first failure stops).</item>
    /// </list>
    /// Then it derives the slot secrets of kept slots whose passphrase or parameters change, under a new salt. A kept slot with
    /// weak parameters (inside the reader bounds, below the writer minimum) and no new parameters is raised to
    /// <see cref="KdfParameters.Default"/>: one more Argon2id run, never a refusal.
    /// </summary>
    /// <param name="vault">The open vault; it is not changed.</param>
    /// <param name="change">The change.</param>
    /// <param name="deriveKey">The key derivation function.</param>
    /// <param name="beforeDerivation">
    /// A check of the caller, run after the planner's own checks and before the first key derivation; it refuses by throwing.
    /// </param>
    /// <returns>The plan, which owns the slot secrets; the caller disposes it.</returns>
    /// <exception cref="ProtectionChangeException">A check refused the change.</exception>
    /// <exception cref="ArgumentException">A new or changed slot breaks the writer rules.</exception>
    /// <exception cref="PlatformNotSupportedException">Unicode normalization is not available (globalization invariant mode).</exception>
    internal static ProtectionPlan Plan(UnlockedVault vault, ProtectionChange change, KdfFunction deriveKey, Action? beforeDerivation = null)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(deriveKey);
        CheckArguments(change);

        if (!vault.IsLineageFullyVerified)
        {
            throw new ProtectionChangeException(ProtectionRefusal.LineageNotVerified);
        }

        var core = vault.KeyBlock.Core;
        ProtectionRules.CheckEpoch(core.Epoch);

        var listedForRemoval = change.RemoveUnsupportedSlots.ToHashSet();
        foreach (var slot in core.Slots)
        {
            if (slot is not PassphraseSlot && !listedForRemoval.Contains(slot.SlotId))
            {
                throw new ProtectionChangeException(ProtectionRefusal.UnsupportedSlots, slot.SlotId);
            }
        }

        var slotsById = core.Slots.ToDictionary(static s => s.SlotId);
        var named = new HashSet<Id16>();
        foreach (var slotId in change.RemoveUnsupportedSlots)
        {
            if (!slotsById.ContainsKey(slotId) || !named.Add(slotId))
            {
                throw new ProtectionChangeException(ProtectionRefusal.UnknownSlot, slotId);
            }
        }

        var keptSlots = new PassphraseSlot[change.Keep.Count];
        for (var i = 0; i < keptSlots.Length; i++)
        {
            var slotId = change.Keep[i].SlotId;
            if (!slotsById.TryGetValue(slotId, out var slot) || slot is not PassphraseSlot passphraseSlot || !named.Add(slotId))
            {
                throw new ProtectionChangeException(ProtectionRefusal.UnknownSlot, slotId);
            }

            keptSlots[i] = passphraseSlot;
        }

        var resolved = ValidateChanges(vault, change, keptSlots);
        beforeDerivation?.Invoke();
        var secrets = new SecretBuffer?[keptSlots.Length];
        try
        {
            VerifyKeptSlots(vault, change, keptSlots, secrets, deriveKey);
            var decisions = new KeptSlotPlan[keptSlots.Length];
            for (var i = 0; i < decisions.Length; i++)
            {
                var kept = change.Keep[i];
                var slot = keptSlots[i];
                var (hint, label, kdf) = resolved[i];
                var passphraseChanged = kept.NewPassphrase is not null;
                var kdfChanged = kdf != slot.Kdf;
                var salt = slot.KdfSalt;
                if (passphraseChanged || kdfChanged)
                {
                    var fresh = new byte[PassphraseSlot.MaxSaltLength];
                    vault.Context.Random.Fill(fresh);
                    salt = fresh;
                    using var material = PassphraseText.ToKeyMaterial(kept.NewPassphrase ?? kept.CurrentPassphrase);
                    var derived = deriveKey(material.Span, salt.Span, kdf, 32);
                    secrets[i]!.Dispose();
                    secrets[i] = derived;
                }

                // A changed slot is one whose salt, parameters or hint change; the label lives in the epoch recipients.
                var changed = passphraseChanged || kdfChanged || !string.Equals(hint, slot.Hint, StringComparison.Ordinal);
                decisions[i] = new KeptSlotPlan(slot.SlotId, salt, kdf, hint, label, secrets[i]!, passphraseChanged, changed);
            }

            var keptIds = decisions.Select(static d => d.SlotId).ToHashSet();
            var removed = core.Slots.Select(static s => s.SlotId).Where(id => !keptIds.Contains(id)).ToArray();
            var reId = removed.Length > 0 || (change.TreatPassphraseChangeAsRemoval && decisions.Any(static d => d.PassphraseChanged));
            var plan = new ProtectionPlan(
                decisions,
                change.Add.ToArray(),
                removed,
                decisions.Where(static d => d.Changed).Select(static d => d.SlotId).ToArray(),
                decisions.Where(static d => !d.Kdf.IsAllowedForWriters).Select(static d => d.SlotId).ToArray(),
                reId);
            Array.Clear(secrets);
            return plan;
        }
        finally
        {
            foreach (var secret in secrets)
            {
                secret?.Dispose();
            }
        }
    }

    private static void CheckArguments(ProtectionChange change)
    {
        ArgumentNullException.ThrowIfNull(change.Keep, nameof(change));
        ArgumentNullException.ThrowIfNull(change.Add, nameof(change));
        ArgumentNullException.ThrowIfNull(change.RemoveUnsupportedSlots, nameof(change));
        foreach (var kept in change.Keep)
        {
            ArgumentNullException.ThrowIfNull(kept, nameof(change));
            ArgumentNullException.ThrowIfNull(kept.CurrentPassphrase, nameof(change));
        }

        foreach (var spec in change.Add)
        {
            ArgumentNullException.ThrowIfNull(spec, nameof(change));
        }
    }

    private static void VerifyKeptSlots(UnlockedVault vault, ProtectionChange change, PassphraseSlot[] keptSlots, SecretBuffer?[] secrets, KdfFunction deriveKey)
    {
        var core = vault.KeyBlock.Core;
        var keys = vault.Keys;
        for (var i = 0; i < keptSlots.Length; i++)
        {
            var slot = keptSlots[i];
            using var vdk = slot.TryUnwrap(change.Keep[i].CurrentPassphrase, keys.VaultId, core.Epoch, core.EpochVerifyKey.Span, deriveKey, out var secret);
            secrets[i] = secret;
            if (vdk is null || !CryptographicOperations.FixedTimeEquals(vdk.Span, keys.Vdk.Span))
            {
                throw new ProtectionChangeException(ProtectionRefusal.WrongPassphrase, slot.SlotId);
            }
        }
    }

    /// <summary>Checks the new and changed slots with the writer rules, without any key derivation, and resolves the kept slots' values.</summary>
    private static (string? Hint, string? Label, KdfParameters Kdf)[] ValidateChanges(UnlockedVault vault, ProtectionChange change, PassphraseSlot[] keptSlots)
    {
        var resolved = new (string? Hint, string? Label, KdfParameters Kdf)[keptSlots.Length];
        for (var i = 0; i < keptSlots.Length; i++)
        {
            var kept = change.Keep[i];
            var slot = keptSlots[i];
            if (kept.NewPassphrase is { } newPassphrase)
            {
                if (newPassphrase.Length == 0)
                {
                    throw new ArgumentException("The new passphrase must not be empty.", nameof(change));
                }

                // Rejects passphrase text that cannot be normalized before any key derivation runs.
                PassphraseText.ToKeyMaterial(newPassphrase).Dispose();
            }

            if (kept.NewKdf is { } newKdf && !newKdf.IsAllowedForWriters)
            {
                throw new ArgumentOutOfRangeException(nameof(change), "The Argon2id parameters are not allowed for writers.");
            }

            var hint = kept.NewHint is null ? slot.Hint : kept.NewHint.Length == 0 ? null : kept.NewHint;
            if (hint is not null
                && (kept.NewHint is { Length: > 0 } || kept.NewPassphrase is not null)
                && HintText.Check(hint, kept.NewPassphrase ?? kept.CurrentPassphrase) != HintCheck.Ok)
            {
                throw new ArgumentException("The hint breaks the hint rules.", nameof(change));
            }

            NewVaultSpec.CheckString(kept.Label, nameof(change));
            var label = kept.Label is null ? CurrentLabel(vault, slot.SlotId) : kept.Label.Length == 0 ? null : kept.Label;

            // Every kept slot's passphrase is available here, so weak parameters (inside the reader bounds, below the writer
            // minimum) are raised to the defaults, with a new salt; they never cause a refusal.
            resolved[i] = (hint, label, kept.NewKdf ?? (slot.Kdf.IsAllowedForWriters ? slot.Kdf : KdfParameters.Default));
        }

        foreach (var spec in change.Add)
        {
            spec.Validate(WriterCheckBypass.None);
        }

        var total = change.Keep.Count + change.Add.Count;
        if (total == 0)
        {
            throw new ProtectionChangeException(ProtectionRefusal.NoSlotsLeft);
        }

        if (total > FormatLimits.MaxSlots)
        {
            throw new ProtectionChangeException(ProtectionRefusal.TooManySlots);
        }

        return resolved;
    }

    /// <summary>Returns the label of a slot's entry in the verified epoch recipients, as stored (not stripped for display).</summary>
    private static string? CurrentLabel(UnlockedVault vault, Id16 slotId)
        => vault.Objects.FirstOrDefault(static o => o.Kind == ObjectKind.EpochRecipients)?.Body is EpochRecipientsBody body
            ? body.Recipients.FirstOrDefault(r => r.SlotId == slotId)?.Label
            : null;
}

/// <summary>The epoch rules of a ChangeProtection.</summary>
internal static class ProtectionRules
{
    /// <summary>Refuses a ChangeProtection when the current epoch has reached the cap of 1,024.</summary>
    /// <param name="currentEpoch">The epoch of the vault's current core.</param>
    /// <exception cref="ProtectionChangeException"><see cref="ProtectionRefusal.EpochCapReached"/>.</exception>
    internal static void CheckEpoch(uint currentEpoch)
    {
        if (currentEpoch >= FormatLimits.EpochCap)
        {
            throw new ProtectionChangeException(ProtectionRefusal.EpochCapReached);
        }
    }

    /// <summary>
    /// Returns whether a writer warns that the vault is near the epoch cap. The writer compares the epoch it is about to write
    /// (the current epoch + 1), unlike <see cref="KeyBlockSummary.IsNearEpochCap"/>, which reports the current epoch for display.
    /// </summary>
    /// <param name="newEpoch">The epoch about to be written.</param>
    /// <returns>True from epoch 950.</returns>
    internal static bool IsNearEpochCap(uint newEpoch) => newEpoch >= FormatLimits.EpochCapWarning;
}

/// <summary>What a ChangeProtection does with one kept passphrase slot.</summary>
/// <param name="SlotId">The slot identifier, unchanged.</param>
/// <param name="KdfSalt">The salt: the current one, or 32 new bytes when the passphrase or the parameters change.</param>
/// <param name="Kdf">The Argon2id parameters: the new ones, else the current ones, raised to the defaults when they are below the writer minimum.</param>
/// <param name="Hint">The hint, or null.</param>
/// <param name="Label">The label of the slot's epoch-recipients entry, or null.</param>
/// <param name="SlotSecret">The slot secret S for <see cref="KdfSalt"/> and <see cref="Kdf"/>: reused from the unwrap, or newly derived. The plan owns it.</param>
/// <param name="PassphraseChanged">Whether the passphrase changes.</param>
/// <param name="Changed">Whether the slot changes: its salt, parameters or hint. A label change alone does not count.</param>
internal sealed record KeptSlotPlan(
    Id16 SlotId,
    ReadOnlyMemory<byte> KdfSalt,
    KdfParameters Kdf,
    string? Hint,
    string? Label,
    SecretBuffer SlotSecret,
    bool PassphraseChanged,
    bool Changed);

/// <summary>The checked slot plan of a ChangeProtection. It owns the slot secrets of the kept slots; dispose it to wipe them.</summary>
internal sealed class ProtectionPlan : IDisposable
{
    /// <summary>Initializes a new instance of the <see cref="ProtectionPlan"/> class.</summary>
    /// <param name="keptSlots">The kept slots, in the order of <see cref="ProtectionChange.Keep"/>; the plan takes their secrets.</param>
    /// <param name="addedSlots">The slots to add.</param>
    /// <param name="removedSlotIds">The slots of the current core that are not kept, in slot order.</param>
    /// <param name="changedSlotIds">The kept slots whose salt, parameters or hint change.</param>
    /// <param name="weakSlotIds">The kept slots that stay below the writer minimum.</param>
    /// <param name="reId">Whether the new epoch re-IDs the vault.</param>
    internal ProtectionPlan(
        IReadOnlyList<KeptSlotPlan> keptSlots,
        IReadOnlyList<PassphraseSlotSpec> addedSlots,
        IReadOnlyList<Id16> removedSlotIds,
        IReadOnlyList<Id16> changedSlotIds,
        IReadOnlyList<Id16> weakSlotIds,
        bool reId)
    {
        KeptSlots = keptSlots;
        AddedSlots = addedSlots;
        RemovedSlotIds = removedSlotIds;
        ChangedSlotIds = changedSlotIds;
        WeakSlotIds = weakSlotIds;
        ReId = reId;
    }

    /// <summary>Gets the kept slots, in the order of <see cref="ProtectionChange.Keep"/>.</summary>
    public IReadOnlyList<KeptSlotPlan> KeptSlots { get; }

    /// <summary>Gets the slots to add, checked with the writer rules.</summary>
    public IReadOnlyList<PassphraseSlotSpec> AddedSlots { get; }

    /// <summary>Gets the slots of the current core that the new core does not have, in slot order.</summary>
    public IReadOnlyList<Id16> RemovedSlotIds { get; }

    /// <summary>
    /// Gets the kept slots whose salt, parameters or hint change (a new passphrase always gets a new salt), in the order of
    /// <see cref="ProtectionChange.Keep"/>. A label-only change is not a slot change: the label is in the epoch recipients.
    /// </summary>
    public IReadOnlyList<Id16> ChangedSlotIds { get; }

    /// <summary>
    /// Gets a value indicating whether the new epoch re-IDs the vault: a slot is removed, or a kept slot gets a new passphrase
    /// and <see cref="ProtectionChange.TreatPassphraseChangeAsRemoval"/> is set.
    /// </summary>
    public bool ReId { get; }

    /// <summary>
    /// Gets the kept slots whose parameters stay below the writer minimum, so the app can warn that they are weak and offer an
    /// upgrade. Raising a slot needs its passphrase; this request takes every kept slot's passphrase and raises every weak
    /// kept slot, so the list is always empty today. It exists for kept slots whose passphrase is not entered.
    /// </summary>
    public IReadOnlyList<Id16> WeakSlotIds { get; }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var kept in KeptSlots)
        {
            kept.SlotSecret.Dispose();
        }
    }
}
