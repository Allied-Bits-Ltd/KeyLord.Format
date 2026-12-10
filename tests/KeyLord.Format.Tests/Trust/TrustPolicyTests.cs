// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Trust;

using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Trust;
using KeyLord.Format.Vaults;
using Xunit;

public sealed class TrustPolicyTests
{
    private const long Day = 86_400_000;

    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    private static readonly Lazy<TrustLineage> SharedLineage = new(TrustLineage.Build, LazyThreadSafetyMode.ExecutionAndPublication);

    private static TrustLineage L => SharedLineage.Value;

    [Fact]
    public void Classify_NoEntry_Unknown()
    {
        var verdict = TrustPolicy.Classify(null, L.Epoch(3), Now, ownCounterInFile: 9);

        Assert.Equal(TrustCase.Unknown, verdict.Case);
        AssertNoChanges(verdict);
        Assert.Equal(0u, verdict.EpochsSpanned);
        Assert.False(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Classify_SameHead_Known()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(5)), L.Epoch(5), Now);

        Assert.Equal(TrustCase.Known, verdict.Case);
        AssertNoChanges(verdict);
        Assert.Equal(0u, verdict.EpochsSpanned);
        Assert.True(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Classify_SameHeadStaleCounter_KnownNotBlocking()
    {
        var entry = Entry(L.Epoch(5)) with { LastCurrent = new VaultTimestamp(Now.UnixMilliseconds - (90 * Day)) };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(5), Now, ownCounterInFile: 6);

        Assert.Equal(TrustCase.Known, verdict.Case);
        AssertNoChanges(verdict);
        Assert.True(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Classify_RemovalOnly_ExtendedNonBlocking()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(2)), L.Epoch(3), Now, ownCounterInFile: 5);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Empty(verdict.Blocking);
        Assert.False(verdict.IsBlocking);
        Assert.Empty(verdict.AddedSlots);
        Assert.Equal([L.B], verdict.RemovedSlots.Select(static s => s.SlotId));
        Assert.Empty(verdict.ChangedSlots);
        Assert.Equal(1u, verdict.EpochsSpanned);
        Assert.False(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Classify_AddedSlot_BlockingAddedIdentity()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(1)), L.Epoch(2), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.AddedIdentity], verdict.Blocking);
        Assert.True(verdict.IsBlocking);
        Assert.Equal([L.B], verdict.AddedSlots.Select(static s => s.SlotId));
        Assert.Empty(verdict.RemovedSlots);
        Assert.Empty(verdict.ChangedSlots);
        Assert.False(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Classify_AddedSlotInRevoked_BlockingAddedAndReAdded()
    {
        var entry = Entry(L.Epoch(1)) with { Revoked = [new RevokedIdentity(L.B, SlotTypes.Passphrase, 1)] };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(2), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.AddedIdentity, BlockingReason.ReAddedIdentity], verdict.Blocking);
        Assert.Equal([L.B], verdict.AddedSlots.Select(static s => s.SlotId));
        Assert.Empty(verdict.RemovedSlots);
        Assert.Empty(verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_FourEpochs_BlockingTooManyAtOnce()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(4)), L.Epoch(8), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.TooManyEpochsAtOnce], verdict.Blocking);
        AssertNoSlotChanges(verdict);
        Assert.Equal(4u, verdict.EpochsSpanned);
    }

    [Fact]
    public void Classify_ThreeEpochs_NotBlockingBySpan()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(4)), L.Epoch(7), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Empty(verdict.Blocking);
        AssertNoSlotChanges(verdict);
        Assert.Equal(3u, verdict.EpochsSpanned);
    }

    [Fact]
    public void Classify_EightRecentPlusThree_Blocking30Days()
    {
        var entry = Entry(L.Epoch(4)) with { EpochLog = Log(recent: 8) };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(7), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.TooManyEpochsIn30Days], verdict.Blocking);
        AssertNoSlotChanges(verdict);
    }

    [Fact]
    public void Classify_SevenRecentPlusThree_NotBlocking()
    {
        var entry = Entry(L.Epoch(4)) with { EpochLog = Log(recent: 7) };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(7), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Empty(verdict.Blocking);
        AssertNoSlotChanges(verdict);
    }

    [Fact]
    public void Classify_LastCurrent31DaysAgo_Blocking()
    {
        var entry = Entry(L.Epoch(4)) with { LastCurrent = new VaultTimestamp(Now.UnixMilliseconds - (31 * Day)) };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(5), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.NotCurrentFor30Days], verdict.Blocking);
        AssertNoSlotChanges(verdict);
    }

    [Fact]
    public void Classify_LastCurrent29DaysAgo_NotBlocking()
    {
        var entry = Entry(L.Epoch(4)) with { LastCurrent = new VaultTimestamp(Now.UnixMilliseconds - (29 * Day)) };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(5), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Empty(verdict.Blocking);

        // Exactly 30 days is not "more than 30 days ago".
        var exactly = entry with { LastCurrent = new VaultTimestamp(Now.UnixMilliseconds - (30 * Day)) };
        Assert.Empty(TrustPolicy.Classify(exactly, L.Epoch(5), Now).Blocking);
    }

    [Fact]
    public void Classify_LastCurrentInFuture_NotBlocking()
    {
        var entry = Entry(L.Epoch(4)) with { LastCurrent = new VaultTimestamp(Now.UnixMilliseconds + (400 * Day)) };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(5), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Empty(verdict.Blocking);
    }

    [Fact]
    public void Classify_EpochLogInFuture_CountedAsRecent()
    {
        var future = Enumerable.Range(1, 8).Select(static i => new EpochAcceptance((uint)i, new VaultTimestamp(Now.UnixMilliseconds + (i * 100 * Day)))).ToArray();
        var entry = Entry(L.Epoch(4)) with { EpochLog = future };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(7), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.TooManyEpochsIn30Days], verdict.Blocking);
    }

    [Fact]
    public void Classify_ChangedPassphraseOnOwnSlot_BlockingChangedOwnSlot()
    {
        var entry = Entry(L.Epoch(8)) with { UnlockedSlots = [L.A], LastSlot = L.A };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(9), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.ChangedOwnSlot], verdict.Blocking);
        Assert.Empty(verdict.AddedSlots);
        Assert.Empty(verdict.RemovedSlots);
        Assert.Equal([new ChangedSlot(L.A, SaltChanged: true, ParametersChanged: false, HintChanged: false)], verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_RaisedParametersOnOwnSlot_Blocking()
    {
        var entry = Entry(L.Epoch(9)) with { UnlockedSlots = [L.C, L.A] };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(10), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.ChangedOwnSlot], verdict.Blocking);
        Assert.Empty(verdict.AddedSlots);
        Assert.Empty(verdict.RemovedSlots);
        Assert.Equal([new ChangedSlot(L.A, SaltChanged: true, ParametersChanged: true, HintChanged: false)], verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_ChangedOtherSlot_NonBlockingListed()
    {
        var entry = Entry(L.Epoch(8)) with { UnlockedSlots = [L.C], LastSlot = L.C };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(9), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Empty(verdict.Blocking);
        Assert.Empty(verdict.AddedSlots);
        Assert.Empty(verdict.RemovedSlots);
        Assert.Equal([new ChangedSlot(L.A, SaltChanged: true, ParametersChanged: false, HintChanged: false)], verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_HintChangedOnlyByControlCharacter_Changed()
    {
        // The file's hint of slot C is "pet"; the pinned raw hint differs only by a control character, which the display form drops.
        var pinned = Entry(L.Epoch(5));
        var entry = pinned with
        {
            Slots = pinned.Slots.Select(static s => s.Hint is null ? s : s with { Hint = s.Hint + "\u0007" }).ToArray(),
            UnlockedSlots = [L.C],
        };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(6), Now);

        Assert.Equal("pet", L.Epoch(6).Slots.Single(s => s.SlotId == L.C).Hint);
        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.ChangedOwnSlot], verdict.Blocking);
        Assert.Equal([new ChangedSlot(L.C, SaltChanged: false, ParametersChanged: false, HintChanged: true)], verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_SlotTypeChangedUnderSameSlotId_RemovedAndAdded()
    {
        // The pinned type of slot C is doctored to X.509; the file keeps C as a passphrase slot: a different identity.
        var pinned = Entry(L.Epoch(5));
        var entry = pinned with { Slots = pinned.Slots.Select(static s => s.Hint is null ? s : s with { SlotType = SlotTypes.X509 }).ToArray() };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(6), Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.AddedIdentity], verdict.Blocking);
        Assert.Equal([L.C], verdict.AddedSlots.Select(static s => s.SlotId));
        Assert.Equal([L.C], verdict.RemovedSlots.Select(static s => s.SlotId));
        Assert.Equal(SlotTypes.X509, verdict.RemovedSlots[0].SlotType);
        Assert.Empty(verdict.ChangedSlots);

        var revoked = entry with { Revoked = [new RevokedIdentity(L.C, SlotTypes.Passphrase, 3)] };
        Assert.Equal([BlockingReason.AddedIdentity, BlockingReason.ReAddedIdentity], TrustPolicy.Classify(revoked, L.Epoch(6), Now).Blocking);
    }

    [Fact]
    public void Classify_UnchangedNonPassphraseSlot_ReportedAdded()
    {
        // An X.509 slot with the same SlotId and type in both epochs: without a pinned verified identity it can't be matched.
        var x509 = Id16.Parse("c0c0c0c0-0000-4000-8000-0000000000a1");
        using var tv = TestVaults.Build(new TestVaultOptions
        {
            Seed = "trust policy x509",
            ReIdSecondEpoch = true,
            OpaqueSlots = [new TestOpaqueSlot(x509, SlotTypes.X509, [], null)],
        });
        var file = VaultFile.ReadLocked(new MemoryStream(tv.ToBytes())).KeyBlock;
        Assert.Equal(2u, file.Epoch);
        var entry = Entry(file) with { Head = file.Links[0].Identity, LineageDigest = file.ComputeLineageDigest(1) };

        var verdict = TrustPolicy.Classify(entry, file, Now);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.AddedIdentity], verdict.Blocking);
        Assert.Equal([x509], verdict.AddedSlots.Select(static s => s.SlotId));
        Assert.Empty(verdict.RemovedSlots);
        Assert.Empty(verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_EntryOfOtherVault_Throws()
    {
        Assert.Throws<ArgumentException>(() => TrustPolicy.Classify(Entry(L.OtherVault), L.Epoch(3), Now));
    }

    [Fact]
    public void Classify_VerdictLists_ReadOnly()
    {
        var entry = Entry(L.Epoch(1)) with { Revoked = [new RevokedIdentity(L.B, SlotTypes.Passphrase, 1)] };
        foreach (var verdict in new[]
        {
            TrustPolicy.Classify(entry, L.Epoch(2), Now),
            TrustPolicy.Classify(Entry(L.Epoch(8)), L.Epoch(9), Now),
            TrustPolicy.Classify(Entry(L.Epoch(2)), L.Epoch(3), Now),
            TrustPolicy.Classify(Entry(L.Epoch(3)), L.Epoch(3), Now),
            TrustPolicy.Classify(null, L.Epoch(3), Now),
        })
        {
            Assert.IsType<ReadOnlyCollection<BlockingReason>>(verdict.Blocking);
            Assert.IsType<ReadOnlyCollection<SlotSummary>>(verdict.AddedSlots);
            Assert.IsType<ReadOnlyCollection<PinnedSlot>>(verdict.RemovedSlots);
            Assert.IsType<ReadOnlyCollection<ChangedSlot>>(verdict.ChangedSlots);
        }
    }

    [Fact]
    public void Classify_StaleCounterOnExtended_BlockingStale()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(2)), L.Epoch(3), Now, ownCounterInFile: 6);

        Assert.Equal(TrustCase.Extended, verdict.Case);
        Assert.Equal([BlockingReason.StaleTrustStore], verdict.Blocking);
        Assert.Equal([L.B], verdict.RemovedSlots.Select(static s => s.SlotId));

        // Nothing recorded for this device counts as lower than any counter in the file (spec 9.3, "Freshness").
        var unrecorded = Entry(L.Epoch(2)) with { DeviceStates = new Dictionary<Id16, long> { [L.A] = 9 } };
        Assert.Equal([BlockingReason.StaleTrustStore], TrustPolicy.Classify(unrecorded, L.Epoch(3), Now, ownCounterInFile: 1).Blocking);

        // An equal or lower counter is not stale, and without the file's counter (before unlock) the rule can't run.
        Assert.Empty(TrustPolicy.Classify(Entry(L.Epoch(2)), L.Epoch(3), Now, ownCounterInFile: 5).Blocking);
        Assert.Empty(TrustPolicy.Classify(Entry(L.Epoch(2)), L.Epoch(3), Now, ownCounterInFile: 4).Blocking);
        Assert.Empty(TrustPolicy.Classify(unrecorded, L.Epoch(3), Now).Blocking);
    }

    [Fact]
    public void Classify_ChangedLastSlotNotInUnlocked_BlockingChangedOwnSlot()
    {
        var entry = Entry(L.Epoch(8)) with { UnlockedSlots = [L.C], LastSlot = L.A };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(9), Now);

        Assert.Equal([BlockingReason.ChangedOwnSlot], verdict.Blocking);
        Assert.Equal([new ChangedSlot(L.A, SaltChanged: true, ParametersChanged: false, HintChanged: false)], verdict.ChangedSlots);
    }

    [Fact]
    public void Classify_RevokedUnderOtherSlotType_NotReAdded()
    {
        var entry = Entry(L.Epoch(1)) with { Revoked = [new RevokedIdentity(L.B, SlotTypes.X509, 1)] };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(2), Now);

        Assert.Equal([BlockingReason.AddedIdentity], verdict.Blocking);
        Assert.Equal([L.B], verdict.AddedSlots.Select(static s => s.SlotId));
    }

    [Fact]
    public void Classify_OlderEpoch_ForkOrRollback()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Epoch(3)), L.Epoch(2), Now);

        Assert.Equal(TrustCase.ForkOrRollback, verdict.Case);
        AssertNoChanges(verdict);
        Assert.False(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Classify_DifferentLinkAtHeadEpoch_ForkOrRollback()
    {
        var verdict = TrustPolicy.Classify(Entry(L.Fork2), L.Epoch(3), Now);

        Assert.Equal(TrustCase.ForkOrRollback, verdict.Case);
        AssertNoChanges(verdict);

        // The same holds at the head epoch itself.
        Assert.Equal(TrustCase.ForkOrRollback, TrustPolicy.Classify(Entry(L.Fork2), L.Epoch(2), Now).Case);
    }

    [Fact]
    public void Classify_GenesisDiffersHeadEqual_ForkOrRollback()
    {
        var entry = Entry(L.Epoch(3)) with { Genesis = L.OtherVault.Genesis.Identity };

        var verdict = TrustPolicy.Classify(entry, L.Epoch(3), Now);

        Assert.Equal(TrustCase.ForkOrRollback, verdict.Case);
        AssertNoChanges(verdict);
        Assert.False(verdict.AllowsAutomaticUnlock);
    }

    [Fact]
    public void Accept_NewEntry_PinsHeadGenesisFingerprintDeviceId()
    {
        var file = L.Epoch(4);
        var fingerprint = Enumerable.Range(1, 30).Select(static i => (byte)i).ToArray();
        var device = Id16.Parse("d0d0d0d0-0000-4000-8000-0000000000b2");
        RecipientInfo[] recipients = [new(L.C, SlotTypes.Passphrase, "phone", true), new(L.A, SlotTypes.Passphrase, null, true)];

        var entry = TrustPolicy.Accept(null, file, recipients, fingerprint, device, Now, confirmedCurrent: true);

        Assert.Equal(file.VaultId, entry.VaultId);
        Assert.Equal(fingerprint, entry.Fingerprint.ToArray());
        Assert.Equal(file.Genesis.Identity, entry.Genesis);
        Assert.Equal(file.Head.Identity, entry.Head);
        Assert.Equal(file.KeyBlockId, entry.HeadKeyBlockId);
        Assert.Equal(file.ComputeLineageDigest(4), entry.LineageDigest.ToArray());
        Assert.Equal(Now, entry.PinnedAt);
        Assert.Equal(Now, entry.LastCurrent);
        Assert.Equal([new EpochAcceptance(4, Now)], entry.EpochLog);
        Assert.Equal(file.Slots.Select(static s => s.SlotId), entry.Slots.Select(static s => s.SlotId));
        Assert.Equal("phone", entry.Slots.Single(s => s.SlotId == L.C).Label);
        Assert.Null(entry.Slots.Single(s => s.SlotId == L.A).Label);
        var c = file.Slots.Single(s => s.SlotId == L.C);
        var pinnedC = entry.Slots.Single(s => s.SlotId == L.C);
        Assert.Equal(c.SlotType, pinnedC.SlotType);
        Assert.Equal(c.Kdf, pinnedC.Kdf);
        Assert.Equal(c.KdfSalt!.Value.ToArray(), pinnedC.KdfSalt!.Value.ToArray());
        Assert.Equal(c.SlotContext!.Value.ToArray(), pinnedC.SlotContext!.Value.ToArray());
        Assert.Equal("pet", pinnedC.Hint);
        Assert.Empty(entry.Revoked);
        Assert.Empty(entry.DeviceStates);
        Assert.Equal(device, entry.DeviceId);
        Assert.Empty(entry.UnlockedSlots);
        Assert.Null(entry.LastSlot);
        Assert.Equal(0, entry.MaxRevision);
    }

    [Fact]
    public void Accept_Extended_AppendsEpochLogAndRevoked()
    {
        var earlier = new EpochAcceptance(2, new VaultTimestamp(Now.UnixMilliseconds - Day));
        var old = Entry(L.Epoch(2)) with { EpochLog = [earlier], UnlockedSlots = [L.A], LastSlot = L.A, MaxRevision = 7 };
        RecipientInfo[] recipients = [new(L.C, SlotTypes.Passphrase, "phone", true)];

        var entry = TrustPolicy.Accept(old, L.Epoch(5), recipients, new byte[32], Id16.Parse("d0d0d0d0-0000-4000-8000-0000000000b2"), Now, confirmedCurrent: true);

        Assert.Equal(L.Epoch(5).Head.Identity, entry.Head);
        Assert.Equal(L.Epoch(5).KeyBlockId, entry.HeadKeyBlockId);
        Assert.Equal(L.Epoch(5).ComputeLineageDigest(5), entry.LineageDigest.ToArray());
        Assert.Equal([earlier, new EpochAcceptance(3, Now), new EpochAcceptance(4, Now), new EpochAcceptance(5, Now)], entry.EpochLog);
        Assert.Equal([new RevokedIdentity(L.B, SlotTypes.Passphrase, 5)], entry.Revoked);
        Assert.Equal(L.Epoch(5).Slots.Select(static s => s.SlotId), entry.Slots.Select(static s => s.SlotId));
        Assert.Equal("phone", entry.Slots.Single(s => s.SlotId == L.C).Label);

        // Kept from the old entry; the fingerprint and device arguments are ignored.
        Assert.Equal(old.Fingerprint, entry.Fingerprint);
        Assert.Equal(old.Genesis, entry.Genesis);
        Assert.Equal(old.DeviceId, entry.DeviceId);
        Assert.Same(old.DeviceStates, entry.DeviceStates);
        Assert.Same(old.UnlockedSlots, entry.UnlockedSlots);
        Assert.Equal(L.A, entry.LastSlot);
        Assert.Equal(7, entry.MaxRevision);

        // A moved head is pinned now.
        Assert.Equal(Now, entry.PinnedAt);

        // An identity already revoked keeps its earliest revocation and isn't listed twice.
        var revokedBefore = old with { Revoked = [new RevokedIdentity(L.B, SlotTypes.Passphrase, 1)] };
        var again = TrustPolicy.Accept(revokedBefore, L.Epoch(5), recipients, new byte[32], old.DeviceId, Now, confirmedCurrent: true);
        Assert.Equal([new RevokedIdentity(L.B, SlotTypes.Passphrase, 1)], again.Revoked);

        // Identities are (SlotId, SlotType): a revocation of the same SlotId under another type is another identity.
        var otherType = old with { Revoked = [new RevokedIdentity(L.B, SlotTypes.X509, 1)] };
        var both = TrustPolicy.Accept(otherType, L.Epoch(5), recipients, new byte[32], old.DeviceId, Now, confirmedCurrent: true);
        Assert.Equal([new RevokedIdentity(L.B, SlotTypes.X509, 1), new RevokedIdentity(L.B, SlotTypes.Passphrase, 5)], both.Revoked);
    }

    [Fact]
    public void Accept_DropsEpochLogOlderThan30Days()
    {
        var recent = new EpochAcceptance(3, new VaultTimestamp(Now.UnixMilliseconds - (29 * Day)));
        var future = new EpochAcceptance(4, new VaultTimestamp(Now.UnixMilliseconds + (5 * Day)));
        var old = Entry(L.Epoch(4)) with
        {
            EpochLog =
            [
                new EpochAcceptance(1, new VaultTimestamp(Now.UnixMilliseconds - (40 * Day))),
                new EpochAcceptance(2, new VaultTimestamp(Now.UnixMilliseconds - (30 * Day))),
                recent,
                future,
            ],
        };

        var entry = TrustPolicy.Accept(old, L.Epoch(5), [], new byte[32], old.DeviceId, Now, confirmedCurrent: true);

        Assert.Equal([recent, future, new EpochAcceptance(5, Now)], entry.EpochLog);
    }

    [Fact]
    public void Accept_NotConfirmedCurrent_KeepsLastCurrent()
    {
        var lastCurrent = new VaultTimestamp(Now.UnixMilliseconds - (10 * Day));
        var old = Entry(L.Epoch(4)) with { LastCurrent = lastCurrent };

        Assert.Equal(lastCurrent, TrustPolicy.Accept(old, L.Epoch(5), [], new byte[32], old.DeviceId, Now, confirmedCurrent: false).LastCurrent);
        Assert.Equal(Now, TrustPolicy.Accept(old, L.Epoch(5), [], new byte[32], old.DeviceId, Now, confirmedCurrent: true).LastCurrent);

        // A new entry was never confirmed current: the earliest time, so the currency rule applies until it is.
        Assert.Equal(default, TrustPolicy.Accept(null, L.Epoch(5), [], new byte[30], old.DeviceId, Now, confirmedCurrent: false).LastCurrent);
    }

    [Fact]
    public void Accept_Known_KeepsPinnedAtWithoutLogging()
    {
        var log = new EpochAcceptance(5, new VaultTimestamp(Now.UnixMilliseconds - Day));
        var pinnedAt = new VaultTimestamp(Now.UnixMilliseconds - (2 * Day));
        var old = Entry(L.Epoch(5)) with { PinnedAt = pinnedAt, EpochLog = [log] };

        var entry = TrustPolicy.Accept(old, L.Epoch(5), [], new byte[32], old.DeviceId, Now, confirmedCurrent: true);

        // The head did not change, so it keeps the time it was pinned.
        Assert.Equal(pinnedAt, entry.PinnedAt);
        Assert.Equal(Now, entry.LastCurrent);
        Assert.Equal([log], entry.EpochLog);
        Assert.Empty(entry.Revoked);
        Assert.Equal(old.Head, entry.Head);
    }

    [Fact]
    public void Accept_NewEntryFingerprintNot30Bytes_Throws()
    {
        foreach (var length in new[] { 0, 29, 31, 32 })
        {
            Assert.Throws<ArgumentException>(() => TrustPolicy.Accept(null, L.Epoch(3), [], new byte[length], TestVaults.DeviceId, Now, true));
        }

        // An existing entry keeps its fingerprint, so the argument is not checked.
        Assert.NotNull(TrustPolicy.Accept(Entry(L.Epoch(3)), L.Epoch(3), [], default, TestVaults.DeviceId, Now, true));
    }

    [Fact]
    public void Accept_Fork_Throws()
    {
        Assert.Throws<ArgumentException>(() => TrustPolicy.Accept(Entry(L.Fork2), L.Epoch(3), [], new byte[32], TestVaults.DeviceId, Now, true));
        Assert.Throws<ArgumentException>(() => TrustPolicy.Accept(Entry(L.Epoch(3)), L.Epoch(2), [], new byte[32], TestVaults.DeviceId, Now, true));
        Assert.Throws<ArgumentException>(() => TrustPolicy.Accept(Entry(L.OtherVault), L.Epoch(3), [], new byte[32], TestVaults.DeviceId, Now, true));
    }

    [Fact]
    public void Accept_ThenClassifySameFile_Known()
    {
        var fresh = TrustPolicy.Accept(null, L.Epoch(3), [], new byte[30], TestVaults.DeviceId, Now, confirmedCurrent: true);
        Assert.Equal(TrustCase.Known, TrustPolicy.Classify(fresh, L.Epoch(3), Now).Case);

        var extended = TrustPolicy.Accept(fresh, L.Epoch(9), [], new byte[32], TestVaults.DeviceId, Now, confirmedCurrent: true);
        Assert.Equal(TrustCase.Known, TrustPolicy.Classify(extended, L.Epoch(9), Now).Case);
        Assert.Equal(TrustCase.Extended, TrustPolicy.Classify(extended, L.Epoch(10), Now).Case);
    }

    [Fact]
    public void ChooseForkDefault_RemovalBranchIsStrictSubset_Chosen()
    {
        // Both branches of epoch 3: the main line removed B; the fork kept A and B unchanged.
        Assert.Equal(0, TrustPolicy.ChooseForkDefault(L.Epoch(3), L.Fork3Kept));
        Assert.Equal(1, TrustPolicy.ChooseForkDefault(L.Fork3Kept, L.Epoch(3)));
    }

    [Fact]
    public void ChooseForkDefault_NeitherSubset_Null()
    {
        // Epoch 2 of the main line added B; the fork added D.
        Assert.Null(TrustPolicy.ChooseForkDefault(L.Epoch(2), L.Fork2Added));

        // Equal sets: no strict subset.
        Assert.Null(TrustPolicy.ChooseForkDefault(L.Fork2, L.Epoch(3)));
    }

    [Fact]
    public void ChooseForkDefault_SaltChangeCountsAsDifferentIdentity_Null()
    {
        // The fork changed A's passphrase: the same SlotId with a new salt is another identity, so {A} and {A'} are disjoint.
        Assert.Null(TrustPolicy.ChooseForkDefault(L.Fork2, L.Fork2NewSalt));

        // With B as well, {A', B} is still not a superset of {A}.
        Assert.Null(TrustPolicy.ChooseForkDefault(L.Fork2NewSalt, L.Epoch(2)));
    }

    [Fact]
    public void ChooseForkDefault_DifferentVaults_Throws()
    {
        Assert.Throws<ArgumentException>(() => TrustPolicy.ChooseForkDefault(L.Epoch(2), L.OtherVault));
    }

    [Fact]
    public void ChooseForkDefault_SameVaultIdOtherGenesis_Throws()
    {
        Assert.Equal(L.Epoch(1).VaultId, L.OtherGenesis.VaultId);
        Assert.NotEqual(L.Epoch(1).Genesis.Identity, L.OtherGenesis.Genesis.Identity);

        Assert.Throws<ArgumentException>(() => TrustPolicy.ChooseForkDefault(L.Epoch(1), L.OtherGenesis));
        Assert.Throws<ArgumentException>(() => TrustPolicy.ChooseForkDefault(L.OtherGenesis, L.Epoch(2)));
    }

    [Fact]
    public void PinFor_NoEntry_Null()
    {
        Assert.Null(TrustPolicy.PinFor(null, new byte[32]));
    }

    [Fact]
    public void PinFor_Entry_HeadEpochAndDigest()
    {
        var file = L.Epoch(3);
        var entry = Entry(file);

        var pin = TrustPolicy.PinFor(entry, file.KeyBlockDigest);

        Assert.NotNull(pin);
        Assert.Equal(3u, pin.Epoch);
        Assert.Equal(file.ComputeLineageDigest(3), pin.LineageDigest.ToArray());
        Assert.Equal(file.KeyBlockDigest.ToArray(), pin.VerifiedKeyBlockDigest!.Value.ToArray());
        Assert.Null(TrustPolicy.PinFor(entry, null)!.VerifiedKeyBlockDigest);

        // The pin works with the reader: the file is read with the links up to the head compared, not verified again.
        using var stream = new MemoryStream(L.Bytes(5));
        Assert.Equal(5u, VaultFile.ReadLocked(stream, TrustPolicy.PinFor(entry, null)).KeyBlock.Epoch);
    }

    [Fact]
    public void PinnedSlot_ToString_HidesHintAndLabel()
    {
        const string Marker = "zq9marker7x";
        var slot = new PinnedSlot(L.A, SlotTypes.Passphrase, null, KdfParameters.WriterMinimum, new byte[32], Marker + "hint", Marker + "label");

        Assert.DoesNotContain(Marker, slot.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Marker, (Entry(L.Epoch(5)) with { Slots = [slot] }).ToString(), StringComparison.Ordinal);
    }

    private static TrustEntry Entry(KeyBlockSummary head)
        => new(
            head.VaultId,
            new byte[32],
            head.Genesis.Identity,
            head.Head.Identity,
            head.KeyBlockId,
            head.ComputeLineageDigest(head.Epoch),
            Now,
            Now,
            [],
            head.Slots.Select(static s => new PinnedSlot(s.SlotId, s.SlotType, s.SlotContext, s.Kdf, s.KdfSalt, s.Hint, null)).ToArray(),
            [],
            new Dictionary<Id16, long> { [TestVaults.DeviceId] = 5 },
            TestVaults.DeviceId,
            [],
            null,
            1);

    /// <summary>Returns an epoch log with <paramref name="recent"/> entries in the last 30 days and two that are not.</summary>
    private static EpochAcceptance[] Log(int recent)
    {
        var log = new List<EpochAcceptance>
        {
            new(1, new VaultTimestamp(Now.UnixMilliseconds - (40 * Day))),
            new(2, new VaultTimestamp(Now.UnixMilliseconds - (30 * Day))),
        };
        for (var i = 0; i < recent; i++)
        {
            log.Add(new EpochAcceptance((uint)(3 + i), new VaultTimestamp(Now.UnixMilliseconds - (30 * Day) + 1 + (i * Day))));
        }

        return log.ToArray();
    }

    private static void AssertNoChanges(TrustVerdict verdict)
    {
        Assert.Empty(verdict.Blocking);
        Assert.False(verdict.IsBlocking);
        AssertNoSlotChanges(verdict);
    }

    private static void AssertNoSlotChanges(TrustVerdict verdict)
    {
        Assert.Empty(verdict.AddedSlots);
        Assert.Empty(verdict.RemovedSlots);
        Assert.Empty(verdict.ChangedSlots);
    }

    /// <summary>
    /// A lineage of ten epochs built with real protection changes, plus a fork at epoch 2 and an unrelated vault. Slot A
    /// (the test passphrase) is in every epoch; B is added at 2 and removed at 3; C (hint "pet") is added at 4; epochs 5 to 8
    /// keep A and C unchanged; epoch 9 changes A's passphrase; epoch 10 raises A's parameters.
    /// </summary>
    private sealed class TrustLineage
    {
        private const string Second = "second passphrase here";
        private const string Third = "third passphrase here";
        private const string Changed = "changed passphrase here";
        private const string Fourth = "fourth passphrase here";

        private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

        private readonly List<byte[]> _files = [];

        private KeyBlockSummary[] _summaries = [];

        public Id16 A { get; private set; }

        public Id16 B { get; private set; }

        public Id16 C { get; private set; }

        public KeyBlockSummary Fork2 { get; private set; } = null!;

        /// <summary>Gets a fork of epoch 2 that keeps A and adds D.</summary>
        public KeyBlockSummary Fork2Added { get; private set; } = null!;

        /// <summary>Gets a fork of epoch 2 that changes A's passphrase (a new salt).</summary>
        public KeyBlockSummary Fork2NewSalt { get; private set; } = null!;

        /// <summary>Gets a fork of epoch 3 that keeps A and B (the main line removed B at epoch 3).</summary>
        public KeyBlockSummary Fork3Kept { get; private set; } = null!;

        public KeyBlockSummary OtherVault { get; private set; } = null!;

        /// <summary>Gets a vault with the same vault identifier as the lineage but another genesis link (created a day later).</summary>
        public KeyBlockSummary OtherGenesis { get; private set; } = null!;

        public static TrustLineage Build()
        {
            var lineage = new TrustLineage();
            using (var tv = TestVaults.Build(new TestVaultOptions { Seed = "trust policy", PassphraseKdf = KdfParameters.WriterMinimum }))
            {
                lineage.A = tv.KeyBlock.Core.Slots[0].SlotId;
                lineage._files.Add(tv.ToBytes());
            }

            using (var other = TestVaults.Build(new TestVaultOptions { Seed = "trust policy other", PassphraseKdf = KdfParameters.WriterMinimum }))
            {
                lineage.OtherVault = Summary(other.ToBytes());
            }

            var later = TestVaults.Now.AddDays(1);
            using (var other = TestVaults.Build(new TestVaultOptions { Seed = "trust policy", PassphraseKdf = KdfParameters.WriterMinimum, Clock = later }))
            {
                lineage.OtherGenesis = Summary(other.ToBytes());
            }

            var a = lineage.A;
            lineage.Fork2 = Fork(lineage._files[0], new ProtectionChange { Keep = [Kept(a)] });
            lineage.Fork2Added = Fork(lineage._files[0], new ProtectionChange { Keep = [Kept(a)], Add = [Spec(Fourth)] });
            lineage.Fork2NewSalt = Fork(lineage._files[0], new ProtectionChange { Keep = [Kept(a) with { NewPassphrase = Fourth.ToCharArray() }] });

#pragma warning disable CA2000 // Each step disposes the vault it replaces; the finally disposes the last one.
            var vault = Open(lineage._files[0]);
#pragma warning restore CA2000
            try
            {
                vault = lineage.Step(vault, new ProtectionChange { Keep = [Kept(a)], Add = [Spec(Second)] }, out var added);
                lineage.B = added.Single();
                vault = lineage.Step(vault, new ProtectionChange { Keep = [Kept(a)] }, out _);
                vault = lineage.Step(vault, new ProtectionChange { Keep = [Kept(a)], Add = [Spec(Third, "pet")] }, out added);
                lineage.C = added.Single();
                var c = lineage.C;
                for (var epoch = 5; epoch <= 8; epoch++)
                {
                    vault = lineage.Step(vault, new ProtectionChange { Keep = [Kept(a), Kept(c, Third)] }, out _);
                }

                vault = lineage.Step(vault, new ProtectionChange { Keep = [Kept(a) with { NewPassphrase = Changed.ToCharArray() }, Kept(c, Third)] }, out _);
                vault = lineage.Step(vault, new ProtectionChange { Keep = [Kept(a, Changed) with { NewKdf = new KdfParameters(65_536, 4, 1) }, Kept(c, Third)] }, out _);
            }
            finally
            {
                vault.Dispose();
            }

            lineage.Fork3Kept = Fork(lineage._files[1], new ProtectionChange { Keep = [Kept(a), Kept(lineage.B, Second)] });
            lineage._summaries = lineage._files.Select(Summary).ToArray();
            return lineage;
        }

        public byte[] Bytes(int epoch) => _files[epoch - 1];

        public KeyBlockSummary Epoch(int epoch)
        {
            var summary = _summaries[epoch - 1];
            Assert.Equal((uint)epoch, summary.Epoch);
            return summary;
        }

        private static KeyBlockSummary Fork(byte[] source, ProtectionChange change)
        {
            using var forkSource = Open(source);

            // The change disposes its source; the using covers a failure before that.
            var (bytes, vault) = Change(forkSource, change);
            vault.Dispose();
            return Summary(bytes);
        }

        private static KeyBlockSummary Summary(byte[] file) => VaultFile.ReadLocked(new MemoryStream(file)).KeyBlock;

        private static KeptPassphraseSlot Kept(Id16 slotId, string passphrase = TestVaults.Passphrase) => new(slotId, passphrase.ToCharArray());

        private static PassphraseSlotSpec Spec(string passphrase, string? hint = null) => new(passphrase.ToCharArray(), hint, Kdf: KdfParameters.WriterMinimum);

        private static (byte[] Bytes, UnlockedVault Vault) Change(UnlockedVault vault, ProtectionChange change)
        {
            using var destination = new MemoryStream();
            var result = vault.ChangeProtection(change, TestVaults.Writer(), destination, null, CachedKdf);
            return (destination.ToArray(), result.Vault);
        }

        private static UnlockedVault Open(byte[] file)
        {
            var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("trust policy tests"));
            return locked.UnlockWithPassphrase(locked.KeyBlock.Slots[0].SlotId, TestVaults.Passphrase, CachedKdf);
        }

        private static SecretBuffer CachedKdf(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
        {
            var key = string.Join('|', Convert.ToHexString(password), Convert.ToHexString(salt), p.ToString(), tagLength.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (!KdfCache.TryGetValue(key, out var value))
            {
                using var derived = Argon2id.Derive(password, salt, p, tagLength);
                value = KdfCache.GetOrAdd(key, derived.Span.ToArray());
            }

            return SecretBuffer.CopyOf(value);
        }

        private UnlockedVault Step(UnlockedVault vault, ProtectionChange change, out IReadOnlyList<Id16> added)
        {
            using var destination = new MemoryStream();
            var result = vault.ChangeProtection(change, TestVaults.Writer(), destination, null, CachedKdf);
            _files.Add(destination.ToArray());
            added = result.Report.AddedSlots;
            return result.Vault;
        }
    }
}
