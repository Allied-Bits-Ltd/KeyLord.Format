// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Trust;

using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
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

        // Without a recorded counter for this device, the store is never stale.
        var unrecorded = Entry(L.Epoch(2)) with { DeviceStates = new Dictionary<Id16, long>() };
        Assert.Empty(TrustPolicy.Classify(unrecorded, L.Epoch(3), Now, ownCounterInFile: 6).Blocking);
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

        private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

        private readonly List<byte[]> _files = [];

        private KeyBlockSummary[] _summaries = [];

        public Id16 A { get; private set; }

        public Id16 B { get; private set; }

        public Id16 C { get; private set; }

        public KeyBlockSummary Fork2 { get; private set; } = null!;

        public KeyBlockSummary OtherVault { get; private set; } = null!;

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

            var a = lineage.A;
            using (var forkSource = Open(lineage._files[0]))
            {
                // The change disposes its source; the using covers a failure before that.
                var (forkBytes, forkVault) = Change(forkSource, new ProtectionChange { Keep = [Kept(a)] });
                forkVault.Dispose();
                lineage.Fork2 = Summary(forkBytes);
            }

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
