// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Trust;

using System.Collections.ObjectModel;
using System.Globalization;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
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

    /// <summary>The length of a vault fingerprint (spec 6.6).</summary>
    private const int FingerprintLength = 30;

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
    /// <para>Links are compared by <see cref="LinkIdentity"/>. Staleness of the trust store blocks only an Extended verdict; it never
    /// blocks Known. The store is stale (spec 9.3, "Freshness") when <paramref name="ownCounterInFile"/> is set and the entry
    /// records no counter for its <c>DeviceId</c>, or a lower one: nothing recorded counts as lower.</para>
    /// <para>This device's own device-state object can be read only after the unlock, so a call before the unlock passes no
    /// <paramref name="ownCounterInFile"/> and the staleness rule can't run. The caller classifies the file again after the
    /// unlock (spec 9.1 step 7) with the counter, before it accepts anything other than Known.</para>
    /// <para>A changed passphrase slot blocks when it is one this device has unlocked with: in <c>UnlockedSlots</c>, or the
    /// <c>LastSlot</c>. Identities are (<c>SlotId</c>, <c>SlotType</c>) pairs, for the revoked list as for the slots: an added
    /// slot is re-added only when the pair is revoked.</para>
    /// <para>Slots are matched by <c>SlotId</c> and <c>SlotType</c>; pinned <c>SlotId</c>s are expected to be unique, and when they
    /// are not, the first pinned slot with an identifier is the one compared. A file slot whose <c>SlotId</c> is pinned under
    /// another <c>SlotType</c> is a different identity: the pinned slot is listed as removed and the file slot as added. A
    /// passphrase slot matched by <c>SlotId</c> and type is changed when its salt, parameters or raw hint differ. A non-passphrase
    /// slot (X.509, device, OpenPGP or an unknown type) is always reported as added, even when its <c>SlotId</c> and type are
    /// pinned: <see cref="PinnedSlot"/> carries no verified identity, and the SlotContext changes every epoch (spec 6.2a), so the
    /// slot can't be shown to name the same key. This stays so until verified identities (certificate, SPKI or OpenPGP
    /// fingerprints) are pinned and compared.</para>
    /// </remarks>
    /// <param name="entry">The pinned entry for the file's vault; null when the trust store has none.</param>
    /// <param name="file">The file's key block, its lineage validated.</param>
    /// <param name="now">The current time.</param>
    /// <param name="ownCounterInFile">
    /// The <c>Counter</c> of this device's own device-state object in the file, when known (after the unlock); null otherwise.
    /// </param>
    /// <returns>The verdict; its lists are read-only.</returns>
    /// <exception cref="ArgumentException"><paramref name="entry"/> is kept for another <c>vault_id</c> than the file's.</exception>
    public static TrustVerdict Classify(TrustEntry? entry, KeyBlockSummary file, VaultTimestamp now, long? ownCounterInFile = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (entry is null)
        {
            return Plain(TrustCase.Unknown);
        }

        if (entry.VaultId != file.VaultId)
        {
            throw new ArgumentException("The trust entry is kept for another vault than the file's.", nameof(entry));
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

    /// <summary>
    /// Returns the entry to pin after a file's key block is accepted (spec 9.3): a new entry for an Unknown vault (trust on first
    /// use), or the existing one moved to the file's head for a Known or Extended file. The app calls it on every trusted open,
    /// after the user confirmed any blocking condition.
    /// </summary>
    /// <remarks>
    /// <para>Both kinds of entry take the file's head (<c>Head</c>, <c>HeadKeyBlockId</c>, <c>LineageDigest</c>) and the file's slots in file order, each labelled from the <paramref name="recipients"/> entry with
    /// the same <c>SlotId</c> (<see cref="RecipientInfo.DisplayLabel"/>), or null.</para>
    /// <para><c>PinnedAt</c> is <paramref name="now"/> for a new entry and when the head moves; an existing entry whose head is the
    /// file's (a Known file) keeps its <c>PinnedAt</c>, the time that head was pinned.</para>
    /// <para><b>New entry.</b> It takes <paramref name="fingerprint"/> (30 bytes), the file's genesis link and <paramref name="newDeviceId"/>, with
    /// no device states, unlocked slots, revocations or last slot. Its epoch log holds only the head epoch: the rate rule counts
    /// the epochs this device accepted, not the vault's history. Its <c>LastCurrent</c> is <paramref name="now"/> when
    /// <paramref name="confirmedCurrent"/>, else the earliest time, so the currency rule applies until the head is confirmed
    /// current.</para>
    /// <para><b>Existing entry.</b> It keeps the fingerprint, genesis, device identifier, device states, unlocked slots, last slot
    /// and maximum revision, and ignores <paramref name="fingerprint"/> and <paramref name="newDeviceId"/>. One acceptance is
    /// logged for each epoch after the old head up to the file's epoch (none for a Known file). The pinned slots removed by the
    /// file (by <c>SlotId</c> and type, as <see cref="Classify"/> reports them) are revoked at the file's epoch; an identity
    /// (<c>SlotId</c> and <c>SlotType</c>) already revoked keeps its earliest revocation. <c>LastCurrent</c> becomes <paramref name="now"/> only when
    /// <paramref name="confirmedCurrent"/>.</para>
    /// <para>The epoch log keeps only the acceptances of the last 30 days (accepted after now - 30 days; future times are kept).</para>
    /// </remarks>
    /// <param name="entry">The pinned entry for the file's vault; null to pin a new one.</param>
    /// <param name="file">The accepted key block, its lineage validated.</param>
    /// <param name="recipients">The verified recipients of the file's epoch, for the slot labels.</param>
    /// <param name="fingerprint">The vault fingerprint (spec 6.6) for a new entry; ignored otherwise.</param>
    /// <param name="newDeviceId">This device's identifier for the vault, for a new entry; ignored otherwise.</param>
    /// <param name="now">The current time.</param>
    /// <param name="confirmedCurrent">Whether the head is confirmed current: a Known open, or a sync that found no newer key block.</param>
    /// <returns>The new entry.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="entry"/> is kept for another vault, or <see cref="Classify"/> gives <see cref="TrustCase.ForkOrRollback"/>,
    /// or <paramref name="entry"/> is null and <paramref name="fingerprint"/> is not 30 bytes.
    /// </exception>
    public static TrustEntry Accept(
        TrustEntry? entry,
        KeyBlockSummary file,
        IReadOnlyList<RecipientInfo> recipients,
        ReadOnlyMemory<byte> fingerprint,
        Id16 newDeviceId,
        VaultTimestamp now,
        bool confirmedCurrent)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(recipients);
        var labels = new Dictionary<Id16, string?>();
        foreach (var recipient in recipients)
        {
            labels.TryAdd(recipient.SlotId, recipient.DisplayLabel);
        }

        var slots = file.Slots
            .Select(s => new PinnedSlot(s.SlotId, s.SlotType, s.SlotContext, s.Kdf, s.KdfSalt, s.Hint, labels.GetValueOrDefault(s.SlotId)))
            .ToList()
            .AsReadOnly();
        var head = file.Head.Identity;
        var lineageDigest = file.ComputeLineageDigest(file.Epoch);
        if (entry is null)
        {
            if (fingerprint.Length != FingerprintLength)
            {
                throw new ArgumentException("A vault fingerprint is 30 bytes.", nameof(fingerprint));
            }

            return new TrustEntry(
                file.VaultId,
                fingerprint.ToArray(),
                file.Genesis.Identity,
                head,
                file.KeyBlockId,
                lineageDigest,
                now,
                confirmedCurrent ? now : default,
                new[] { new EpochAcceptance(file.Epoch, now) }.AsReadOnly(),
                slots,
                Array.Empty<RevokedIdentity>().AsReadOnly(),
                new Dictionary<Id16, long>().AsReadOnly(),
                newDeviceId,
                Array.Empty<Id16>().AsReadOnly(),
                null,
                0);
        }

        // Classify also refuses an entry of another vault.
        var verdict = Classify(entry, file, now);
        if (verdict.Case == TrustCase.ForkOrRollback)
        {
            throw new ArgumentException("The file is a fork or a rollback of the pinned head; it can't be accepted.", nameof(file));
        }

        var log = entry.EpochLog.ToList();
        for (var epoch = entry.Head.Epoch + 1; epoch <= file.Epoch; epoch++)
        {
            log.Add(new EpochAcceptance(epoch, now));
        }

        log.RemoveAll(e => !IsRecent(e.AcceptedAt, now));
        var revoked = entry.Revoked.ToList();
        foreach (var removed in verdict.RemovedSlots)
        {
            var index = revoked.FindIndex(r => r.SlotId == removed.SlotId && r.SlotType == removed.SlotType);
            if (index < 0)
            {
                revoked.Add(new RevokedIdentity(removed.SlotId, removed.SlotType, file.Epoch));
            }
            else if (revoked[index].Epoch > file.Epoch)
            {
                revoked[index] = revoked[index] with { Epoch = file.Epoch };
            }
        }

        return entry with
        {
            Head = head,
            HeadKeyBlockId = file.KeyBlockId,
            LineageDigest = lineageDigest,
            PinnedAt = head == entry.Head ? entry.PinnedAt : now,
            LastCurrent = confirmedCurrent ? now : entry.LastCurrent,
            EpochLog = log.AsReadOnly(),
            Slots = slots,
            Revoked = revoked.AsReadOnly(),
        };
    }

    /// <summary>
    /// Chooses the default branch of a fork (spec 9.3, "Fork choice"): the branch whose identity set is a strict subset of the
    /// other's, which is the more restrictive one, typically the one that carried out a removal.
    /// </summary>
    /// <remarks>
    /// The identity of a passphrase slot is the full (<c>SlotId</c>, <c>KdfSalt</c>, parameters, raw hint), so a changed passphrase
    /// or hint is another identity. Any other slot is (<c>SlotId</c>, <c>SlotType</c>, <c>SlotContext</c>). The sets are compared
    /// as sets.
    /// </remarks>
    /// <param name="first">The key block of the first branch.</param>
    /// <param name="second">The key block of the second branch.</param>
    /// <returns>0 or 1, the index of the branch whose set is a strict subset of the other's; null when the sets are equal or neither is a subset.</returns>
    /// <exception cref="ArgumentException">The two key blocks belong to different vaults, or don't share the same genesis link.</exception>
    public static int? ChooseForkDefault(KeyBlockSummary first, KeyBlockSummary second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.VaultId != second.VaultId)
        {
            throw new ArgumentException("The two key blocks belong to different vaults.", nameof(second));
        }

        if (first.Genesis.Identity != second.Genesis.Identity)
        {
            throw new ArgumentException("The two key blocks don't share the same genesis link; they are not branches of one vault.", nameof(second));
        }

        var a = Identities(first);
        var b = Identities(second);
        if (a.IsProperSubsetOf(b))
        {
            return 0;
        }

        return b.IsProperSubsetOf(a) ? 1 : null;
    }

    private static TrustVerdict Plain(TrustCase trustCase)
        => new(
            trustCase,
            ReadOnlyCollection<BlockingReason>.Empty,
            ReadOnlyCollection<SlotSummary>.Empty,
            ReadOnlyCollection<PinnedSlot>.Empty,
            ReadOnlyCollection<ChangedSlot>.Empty,
            0);

    private static TrustVerdict Extended(TrustEntry entry, KeyBlockSummary file, VaultTimestamp now, long? ownCounterInFile)
    {
        var pinned = new Dictionary<Id16, PinnedSlot>();
        foreach (var slot in entry.Slots)
        {
            pinned.TryAdd(slot.SlotId, slot);
        }

        // A pinned slot is kept only when the file has a slot with the same SlotId and the same SlotType.
        var fileSlots = file.Slots.Select(static s => (s.SlotId, s.SlotType)).ToHashSet();
        var removed = entry.Slots.Where(s => !fileSlots.Contains((s.SlotId, s.SlotType))).ToList();
        var added = new List<SlotSummary>();
        var changed = new List<ChangedSlot>();
        foreach (var slot in file.Slots)
        {
            // An unpinned SlotId, a SlotType other than the pinned one, or any non-passphrase slot (no verified identity is
            // pinned to compare) is an added identity.
            if (!pinned.TryGetValue(slot.SlotId, out var old) || old.SlotType != slot.SlotType || slot.SlotType != SlotTypes.Passphrase)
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

        var revoked = entry.Revoked.Select(static r => (r.SlotId, r.SlotType)).ToHashSet();
        if (added.Exists(s => revoked.Contains((s.SlotId, s.SlotType))))
        {
            reasons.Add(BlockingReason.ReAddedIdentity);
        }

        if (spanned > MaxEpochsAtOnce)
        {
            reasons.Add(BlockingReason.TooManyEpochsAtOnce);
        }

        // "In the last 30 days": accepted after now - 30 days, so times in the future count. Int128 keeps extreme stamps from overflowing.
        var recent = entry.EpochLog.Count(e => IsRecent(e.AcceptedAt, now));
        if ((long)recent + spanned > MaxEpochsIn30Days)
        {
            reasons.Add(BlockingReason.TooManyEpochsIn30Days);
        }

        // "More than 30 days ago": strictly more; a LastCurrent in the future never triggers it.
        if ((Int128)now.UnixMilliseconds - entry.LastCurrent.UnixMilliseconds > ThirtyDaysMs)
        {
            reasons.Add(BlockingReason.NotCurrentFor30Days);
        }

        // The slots this device unlocks with: every one it has unlocked with, and the one it used last.
        var unlocked = entry.UnlockedSlots.ToHashSet();
        if (entry.LastSlot is { } last)
        {
            unlocked.Add(last);
        }

        if (changed.Exists(c => unlocked.Contains(c.SlotId)))
        {
            reasons.Add(BlockingReason.ChangedOwnSlot);
        }

        // Spec 9.3 "Freshness": a counter higher than the store records is stale, and nothing recorded counts as lower.
        if (ownCounterInFile is { } own
            && (!entry.DeviceStates.TryGetValue(entry.DeviceId, out var recorded) || own > recorded))
        {
            reasons.Add(BlockingReason.StaleTrustStore);
        }

        return new TrustVerdict(TrustCase.Extended, reasons.AsReadOnly(), added.AsReadOnly(), removed.AsReadOnly(), changed.AsReadOnly(), spanned);
    }

    /// <summary>Whether a time is in the last 30 days: after now - 30 days, so future times count.</summary>
    private static bool IsRecent(VaultTimestamp time, VaultTimestamp now) => (Int128)now.UnixMilliseconds - time.UnixMilliseconds < ThirtyDaysMs;

    /// <summary>Returns the identity set of a key block for the fork choice, each identity as an unambiguous string.</summary>
    private static HashSet<string> Identities(KeyBlockSummary file)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var slot in file.Slots)
        {
            var id = slot.SlotId.ToString();
            if (slot.SlotType == SlotTypes.Passphrase)
            {
                // The hint is last, so its text can't run into another field.
                var kdf = slot.Kdf is { } p ? string.Create(CultureInfo.InvariantCulture, $"{p.MemoryKiB},{p.Iterations},{p.Parallelism}") : "-";
                set.Add($"P|{id}|{Hex(slot.KdfSalt)}|{kdf}|{(slot.Hint is null ? "-" : "+" + slot.Hint)}");
            }
            else
            {
                set.Add(string.Create(CultureInfo.InvariantCulture, $"O|{id}|{slot.SlotType}|{Hex(slot.SlotContext)}"));
            }
        }

        return set;
    }

    private static string Hex(ReadOnlyMemory<byte>? bytes) => bytes is { } b ? Convert.ToHexString(b.Span) : "-";

    private static bool SameBytes(ReadOnlyMemory<byte>? a, ReadOnlyMemory<byte>? b)
        => a.HasValue == b.HasValue && (!a.HasValue || a.Value.Span.SequenceEqual(b!.Value.Span));
}
