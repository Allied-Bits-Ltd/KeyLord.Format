// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Trust;

using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Vaults;

/// <summary>
/// The pre-unlock trust policy (spec 9.1 step 3, spec 9.3): it compares a file's key block with what a device pinned for the vault.
/// It is pure: it neither reads nor writes a trust store.
/// </summary>
public static class TrustPolicy
{
    /// <summary>The 30 days of the rate and currency rules, in milliseconds.</summary>
    private const long ThirtyDaysMs = 30L * 86_400_000L;

    /// <summary>The most epochs one Extended change may span without blocking.</summary>
    private const uint MaxEpochsAtOnce = 3;

    /// <summary>The most epochs that may be accepted in 30 days without blocking.</summary>
    private const int MaxEpochsIn30Days = 10;

    private static readonly IReadOnlyList<BlockingReason> NoReasons = [];

    /// <summary>
    /// Classifies a file's key block against the pinned entry (spec 9.3, "Pre-unlock decision" and "Extended handling").
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><b>Unknown</b>: <paramref name="entry"/> is null.</item>
    /// <item><b>ForkOrRollback</b>: the genesis link differs, the file's epoch is below the head's, or the file's link at the head's
    /// epoch differs from the head.</item>
    /// <item><b>Known</b>: the file's last link equals the head (and the genesis is equal).</item>
    /// <item><b>Extended</b>: otherwise, with the slot differences and the blocking conditions.</item>
    /// </list>
    /// Links are compared by <see cref="LinkIdentity"/>. Staleness of the trust store blocks only an Extended verdict; it never
    /// blocks Known. The caller must pass the entry kept for the file's <c>vault_id</c>.
    /// </remarks>
    /// <param name="entry">The pinned entry for the file's vault; null when the trust store has none.</param>
    /// <param name="file">The file's key block, its lineage validated.</param>
    /// <param name="now">The current time.</param>
    /// <param name="ownCounterInFile">The <c>Counter</c> of this device's own device-state object in the file, when known; null otherwise.</param>
    /// <returns>The verdict.</returns>
    public static TrustVerdict Classify(TrustEntry? entry, KeyBlockSummary file, VaultTimestamp now, long? ownCounterInFile = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (entry is null)
        {
            return Plain(TrustCase.Unknown);
        }

        if (file.Genesis.Identity != entry.Genesis || file.Epoch < entry.Head.Epoch)
        {
            return Plain(TrustCase.ForkOrRollback);
        }

        var atHead = file.Links.FirstOrDefault(l => l.Epoch == entry.Head.Epoch);
        if (atHead is null || atHead.Identity != entry.Head)
        {
            return Plain(TrustCase.ForkOrRollback);
        }

        if (file.Head.Identity == entry.Head)
        {
            return Plain(TrustCase.Known);
        }

        return Extended(entry, file, now, ownCounterInFile);
    }

    /// <summary>
    /// Returns the lineage pin for reading a file of the vault (spec 9.1 step 2, "Cost"): the pinned head's epoch and lineage digest.
    /// </summary>
    /// <param name="entry">The pinned entry; null when the trust store has none.</param>
    /// <param name="verifiedKeyBlockDigest">The digest of a key block this device has fully verified before, when it has one; null otherwise.</param>
    /// <returns>The pin, or null without an entry.</returns>
    public static LineagePin? PinFor(TrustEntry? entry, ReadOnlyMemory<byte>? verifiedKeyBlockDigest)
        => entry is null
            ? null
            : new LineagePin(entry.Head.Epoch, entry.LineageDigest) { VerifiedKeyBlockDigest = verifiedKeyBlockDigest };

    private static TrustVerdict Plain(TrustCase trustCase) => new(trustCase, NoReasons, [], [], [], 0);

    private static TrustVerdict Extended(TrustEntry entry, KeyBlockSummary file, VaultTimestamp now, long? ownCounterInFile)
    {
        var pinned = new Dictionary<Id16, PinnedSlot>();
        foreach (var slot in entry.Slots)
        {
            pinned.TryAdd(slot.SlotId, slot);
        }

        var fileIds = file.Slots.Select(static s => s.SlotId).ToHashSet();
        var removed = entry.Slots.Where(s => !fileIds.Contains(s.SlotId)).ToArray();
        var added = new List<SlotSummary>();
        var changed = new List<ChangedSlot>();
        foreach (var slot in file.Slots)
        {
            if (!pinned.TryGetValue(slot.SlotId, out var old))
            {
                added.Add(slot);
                continue;
            }

            var saltChanged = !SameBytes(old.KdfSalt, slot.KdfSalt);
            var parametersChanged = !Equals(old.Kdf, slot.Kdf);
            var hintChanged = !string.Equals(old.Hint, slot.Hint, StringComparison.Ordinal);
            if (saltChanged || parametersChanged || hintChanged)
            {
                changed.Add(new ChangedSlot(slot.SlotId, saltChanged, parametersChanged, hintChanged));
            }
        }

        var spanned = file.Epoch - entry.Head.Epoch;
        var reasons = new List<BlockingReason>();
        if (added.Count > 0)
        {
            reasons.Add(BlockingReason.AddedIdentity);
        }

        var revoked = entry.Revoked.Select(static r => r.SlotId).ToHashSet();
        if (added.Exists(s => revoked.Contains(s.SlotId)))
        {
            reasons.Add(BlockingReason.ReAddedIdentity);
        }

        if (spanned > MaxEpochsAtOnce)
        {
            reasons.Add(BlockingReason.TooManyEpochsAtOnce);
        }

        // "In the last 30 days": accepted after now - 30 days, so times in the future count. Int128 keeps extreme stamps from overflowing.
        var recent = entry.EpochLog.Count(e => (Int128)now.UnixMilliseconds - e.AcceptedAt.UnixMilliseconds < ThirtyDaysMs);
        if ((long)recent + spanned > MaxEpochsIn30Days)
        {
            reasons.Add(BlockingReason.TooManyEpochsIn30Days);
        }

        // "More than 30 days ago": strictly more; a LastCurrent in the future never triggers it.
        if ((Int128)now.UnixMilliseconds - entry.LastCurrent.UnixMilliseconds > ThirtyDaysMs)
        {
            reasons.Add(BlockingReason.NotCurrentFor30Days);
        }

        var unlocked = entry.UnlockedSlots.ToHashSet();
        if (changed.Exists(c => unlocked.Contains(c.SlotId)))
        {
            reasons.Add(BlockingReason.ChangedOwnSlot);
        }

        // Without a recorded counter for this device there is nothing to be stale against.
        if (ownCounterInFile is { } own
            && entry.DeviceStates.TryGetValue(entry.DeviceId, out var recorded)
            && own > recorded)
        {
            reasons.Add(BlockingReason.StaleTrustStore);
        }

        return new TrustVerdict(TrustCase.Extended, reasons, added, removed, changed, spanned);
    }

    private static bool SameBytes(ReadOnlyMemory<byte>? a, ReadOnlyMemory<byte>? b)
        => a.HasValue == b.HasValue && (!a.HasValue || a.Value.Span.SequenceEqual(b!.Value.Span));
}
