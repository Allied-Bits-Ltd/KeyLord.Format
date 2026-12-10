// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using System.Collections.Concurrent;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class ProtectionPlannerTests
{
    private const string Alpha = "alpha passphrase one";
    private const string Bravo = "bravo passphrase two";
    private const string Charlie = "charlie passphrase three";

    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    private static readonly Id16 OpaqueId = Id16.Parse("c0c0c0c0-0000-4000-8000-000000000001");

    private static readonly KdfParameters StrongerKdf = new(131_072, 3, 1);

    [Theory]
    [InlineData(1u, true)]
    [InlineData(1_023u, true)]
    [InlineData(1_024u, false)]
    public void CheckEpoch_RefusesAtCap(uint epoch, bool allowed)
    {
        if (allowed)
        {
            ProtectionRules.CheckEpoch(epoch);
        }
        else
        {
            var ex = Assert.Throws<ProtectionChangeException>(() => ProtectionRules.CheckEpoch(epoch));
            Assert.Equal(ProtectionRefusal.EpochCapReached, ex.Reason);
        }
    }

    [Theory]
    [InlineData(949u, false)]
    [InlineData(950u, true)]
    [InlineData(1_024u, true)]
    public void IsNearEpochCap_From950(uint newEpoch, bool near) => Assert.Equal(near, ProtectionRules.IsNearEpochCap(newEpoch));

    [Fact]
    public void Plan_WrongCurrentPassphraseForSecondKeptSlot_RefusedWithThatSlotId()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [Alpha, Bravo, Charlie] });
        using var vault = Open(tv, Alpha);
        var kdf = new CountingKdf();
        var change = new ProtectionChange
        {
            Keep = [Kept(SlotOf(tv, Alpha), Alpha), Kept(SlotOf(tv, Bravo), "bravo passphrase tow"), Kept(SlotOf(tv, Charlie), Charlie)],
        };

        var ex = AssertRefused(ProtectionRefusal.WrongPassphrase, vault, change, kdf);

        Assert.Equal(SlotOf(tv, Bravo), ex.SlotId);
        Assert.Equal(2, kdf.Count);
    }

    [Fact]
    public void Plan_SlotNotKept_Removed_ReId()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [Alpha, Bravo] });
        using var vault = Open(tv, Alpha);

        using var plan = Plan(vault, new ProtectionChange { Keep = [Kept(SlotOf(tv, Alpha), Alpha)] });

        Assert.True(plan.ReId);
        Assert.Equal([SlotOf(tv, Bravo)], plan.RemovedSlotIds);
        Assert.Equal(SlotOf(tv, Alpha), Assert.Single(plan.KeptSlots).SlotId);
        Assert.Empty(plan.ChangedSlotIds);
    }

    [Fact]
    public void Plan_PassphraseChanged_SameSlotId_NoReId()
    {
        using var tv = Build();
        using var vault = Open(tv);
        var slotId = SlotOf(tv, TestVaults.Passphrase);

        using var plan = Plan(vault, new ProtectionChange { Keep = [Kept(slotId, TestVaults.Passphrase) with { NewPassphrase = "a new passphrase".ToCharArray() }] });

        Assert.False(plan.ReId);
        Assert.Empty(plan.RemovedSlotIds);
        Assert.Equal(slotId, Assert.Single(plan.KeptSlots).SlotId);
        Assert.Equal([slotId], plan.ChangedSlotIds);
    }

    [Fact]
    public void Plan_PassphraseChangedTreatedAsRemoval_ReId()
    {
        using var tv = Build();
        using var vault = Open(tv);
        var slotId = SlotOf(tv, TestVaults.Passphrase);
        var change = new ProtectionChange
        {
            Keep = [Kept(slotId, TestVaults.Passphrase) with { NewPassphrase = "a new passphrase".ToCharArray() }],
            TreatPassphraseChangeAsRemoval = true,
        };

        using var plan = Plan(vault, change);

        Assert.True(plan.ReId);
        Assert.Empty(plan.RemovedSlotIds);
        Assert.Equal(slotId, Assert.Single(plan.KeptSlots).SlotId);
    }

    [Fact]
    public void Plan_TreatAsRemovalWithoutPassphraseChange_NoReId()
    {
        using var tv = Build();
        using var vault = Open(tv);
        var slotId = SlotOf(tv, TestVaults.Passphrase);
        var change = new ProtectionChange
        {
            Keep = [Kept(slotId, TestVaults.Passphrase) with { NewHint = "first pet" }],
            TreatPassphraseChangeAsRemoval = true,
        };

        using var plan = Plan(vault, change);

        Assert.False(plan.ReId);
        Assert.Equal([slotId], plan.ChangedSlotIds);
    }

    [Theory]
    [InlineData("hint_only", true)]
    [InlineData("label_only", true)]
    [InlineData("new_kdf", false)]
    [InlineData("new_passphrase", false)]
    public void Plan_KeptSlotKeepsSaltUnlessPassphraseOrKdfChanged(string change, bool sameSalt)
    {
        using var tv = Build();
        using var vault = Open(tv);
        var slotId = SlotOf(tv, TestVaults.Passphrase);
        var slot = (PassphraseSlot)tv.KeyBlock.Core.Slots.Single(s => s.SlotId == slotId);
        var kept = Kept(slotId, TestVaults.Passphrase);
        kept = change switch
        {
            "hint_only" => kept with { NewHint = "first pet" },
            "label_only" => kept with { Label = "Laptop" },
            "new_kdf" => kept with { NewKdf = StrongerKdf },
            "new_passphrase" => kept with { NewPassphrase = "a new passphrase".ToCharArray() },
            _ => throw new ArgumentOutOfRangeException(nameof(change)),
        };
        var kdf = new CountingKdf();

        using var plan = ProtectionPlanner.Plan(vault, new ProtectionChange { Keep = [kept] }, kdf.Derive);

        var decision = Assert.Single(plan.KeptSlots);
        Assert.Equal(slotId, decision.SlotId);
        Assert.Equal(sameSalt, decision.KdfSalt.Span.SequenceEqual(slot.KdfSalt.Span));
        Assert.Equal(PassphraseSlot.MaxSaltLength, decision.KdfSalt.Length);
        Assert.Equal(sameSalt ? 1 : 2, kdf.Count);
        Assert.Equal(change == "hint_only" ? "first pet" : null, decision.Hint);
        Assert.Equal(change == "label_only" ? "Laptop" : null, decision.Label);
        Assert.Equal(change == "new_kdf" ? StrongerKdf : KdfParameters.WriterMinimum, decision.Kdf);
        var passphrase = change == "new_passphrase" ? "a new passphrase" : TestVaults.Passphrase;
        Assert.Equal(ExpectedSecret(passphrase, decision.KdfSalt, decision.Kdf), decision.SlotSecret.Span.ToArray());
        Assert.Equal(change == "label_only" ? [] : [slotId], plan.ChangedSlotIds);
        Assert.False(plan.ReId);
        Assert.Empty(plan.WeakSlotIds);
    }

    [Fact]
    public void Plan_KeptSlotUnchanged_ReusesSlotSecret_OneArgon2PerKeptSlot()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [Alpha, Bravo] });
        using var vault = Open(tv, Alpha);
        var kdf = new CountingKdf();
        var change = new ProtectionChange { Keep = [Kept(SlotOf(tv, Bravo), Bravo), Kept(SlotOf(tv, Alpha), Alpha)] };

        var plan = ProtectionPlanner.Plan(vault, change, kdf.Derive);

        Assert.Equal(2, kdf.Count);
        Assert.Equal([SlotOf(tv, Bravo), SlotOf(tv, Alpha)], plan.KeptSlots.Select(static k => k.SlotId).ToArray());
        foreach (var (decision, passphrase) in plan.KeptSlots.Zip([Bravo, Alpha]))
        {
            var slot = (PassphraseSlot)tv.KeyBlock.Core.Slots.Single(s => s.SlotId == decision.SlotId);
            Assert.Equal(slot.KdfSalt.ToArray(), decision.KdfSalt.ToArray());
            Assert.Equal(slot.Kdf, decision.Kdf);
            Assert.Null(decision.Hint);
            Assert.False(decision.Changed);
            Assert.Equal(ExpectedSecret(passphrase, slot.KdfSalt, slot.Kdf), decision.SlotSecret.Span.ToArray());
        }

        Assert.Empty(plan.ChangedSlotIds);
        Assert.Empty(plan.RemovedSlotIds);
        Assert.False(plan.ReId);
        var secret = plan.KeptSlots[0].SlotSecret;
        plan.Dispose();
        Assert.Throws<ObjectDisposedException>(() => secret.Span.Length);
    }

    [Theory]
    [InlineData(2L)]
    [InlineData(4L)]
    [InlineData(7L)]
    public void Plan_UnsupportedSlotPresent_Refused(long slotType)
    {
        using var tv = Build(new TestVaultOptions { OpaqueSlots = [Opaque(slotType)] });
        using var vault = Open(tv);
        var kdf = new CountingKdf();

        var ex = AssertRefused(ProtectionRefusal.UnsupportedSlots, vault, new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)] }, kdf);

        Assert.Equal(OpaqueId, ex.SlotId);
        Assert.Equal(0, kdf.Count);
    }

    [Fact]
    public void Plan_Type4SlotRemovedExplicitly_ReId()
    {
        using var tv = Build(new TestVaultOptions { OpaqueSlots = [Opaque(SlotTypes.OpenPgp)] });
        using var vault = Open(tv);
        var change = new ProtectionChange
        {
            Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)],
            RemoveUnsupportedSlots = [OpaqueId],
        };

        using var plan = Plan(vault, change);

        Assert.True(plan.ReId);
        Assert.Equal([OpaqueId], plan.RemovedSlotIds);
        Assert.Equal(SlotOf(tv, TestVaults.Passphrase), Assert.Single(plan.KeptSlots).SlotId);
    }

    [Fact]
    public void Plan_MalformedPassphraseSlot_RefusedUnlessRemoved()
    {
        using var tv = Build(new TestVaultOptions { OpaqueSlots = [new TestOpaqueSlot(OpaqueId, SlotTypes.Passphrase, [], new RecipientEntry(OpaqueId))] });
        using var vault = Open(tv);
        var keep = new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)] };

        var ex = AssertRefused(ProtectionRefusal.UnsupportedSlots, vault, keep, new CountingKdf());
        Assert.Equal(OpaqueId, ex.SlotId);

        using var plan = Plan(vault, keep with { RemoveUnsupportedSlots = [OpaqueId] });
        Assert.True(plan.ReId);
        Assert.Equal([OpaqueId], plan.RemovedSlotIds);
    }

    [Fact]
    public void Plan_NoSlotsLeft_Refused()
    {
        using var tv = Build();
        using var vault = Open(tv);
        var kdf = new CountingKdf();

        AssertRefused(ProtectionRefusal.NoSlotsLeft, vault, new ProtectionChange(), kdf);

        Assert.Equal(0, kdf.Count);
    }

    [Fact]
    public void Plan_ThirtyThreeSlots_Refused()
    {
        using var tv = Build();
        using var vault = Open(tv);
        var added = Enumerable.Range(1, 32)
            .Select(static i => new PassphraseSlotSpec($"added passphrase {i}".ToCharArray(), Kdf: KdfParameters.WriterMinimum))
            .ToArray();
        var change = new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)], Add = added };

        var kdf = new CountingKdf();
        AssertRefused(ProtectionRefusal.TooManySlots, vault, change, kdf);
        Assert.Equal(0, kdf.Count);

        using var plan = Plan(vault, change with { Add = added[..31] });
        Assert.Equal(31, plan.AddedSlots.Count);
        Assert.False(plan.ReId);
    }

    [Fact]
    public void Plan_KeepNamesUnknownSlot_Refused()
    {
        using var tv = Build(new TestVaultOptions { OpaqueSlots = [Opaque(7)] });
        using var vault = Open(tv);
        var slotId = SlotOf(tv, TestVaults.Passphrase);
        var unknownId = Id16.Parse("c0c0c0c0-0000-4000-8000-0000000000ff");
        var kdf = new CountingKdf();
        var valid = new ProtectionChange { Keep = [Kept(slotId, TestVaults.Passphrase)], RemoveUnsupportedSlots = [OpaqueId] };

        var cases = new (ProtectionChange Change, Id16 SlotId)[]
        {
            (valid with { Keep = [Kept(unknownId, TestVaults.Passphrase)] }, unknownId),
            (valid with { Keep = [Kept(slotId, TestVaults.Passphrase), Kept(slotId, TestVaults.Passphrase)] }, slotId),
            (valid with { Keep = [Kept(slotId, TestVaults.Passphrase), Kept(OpaqueId, TestVaults.Passphrase)] }, OpaqueId),
            (valid with { RemoveUnsupportedSlots = [OpaqueId, unknownId] }, unknownId),
            (valid with { RemoveUnsupportedSlots = [OpaqueId, OpaqueId] }, OpaqueId),
            (valid with { RemoveUnsupportedSlots = [OpaqueId, slotId] }, slotId),
        };

        foreach (var (change, expected) in cases)
        {
            Assert.Equal(expected, AssertRefused(ProtectionRefusal.UnknownSlot, vault, change, kdf).SlotId);
        }

        Assert.Equal(0, kdf.Count);
    }

    [Fact]
    public void Plan_KeptSlotWithKdfOutsideReaderBounds_RefusedWrongPassphrase()
    {
        var rawId = Id16.Parse("c0c0c0c0-0000-4000-8000-000000000002");
        var options = new TestVaultOptions { RawPassphraseSlots = [new TestRawPassphraseSlot(rawId, KdfIds.Argon2id, new KdfParameters(19_456, 1, 1))] };
        using var tv = Build(options);
        using var vault = Open(tv);
        var kdf = new CountingKdf();
        var keepAll = new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase), Kept(rawId, TestVaults.Passphrase)] };

        var ex = AssertRefused(ProtectionRefusal.WrongPassphrase, vault, keepAll, kdf);

        Assert.Equal(rawId, ex.SlotId);
        Assert.Equal(1, kdf.Count);
        using var plan = Plan(vault, keepAll with { Keep = [keepAll.Keep[0]] });
        Assert.Equal([rawId], plan.RemovedSlotIds);
        Assert.True(plan.ReId);
    }

    [Fact]
    public void Plan_AddedSlot_EmptyPassphraseOrBadHint_ArgumentException()
    {
        using var tv = Build();
        using var vault = Open(tv);
        var kept = new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)] };

        Assert.ThrowsAny<ArgumentException>(
            () => Plan(vault, kept with { Add = [new PassphraseSlotSpec([], Kdf: KdfParameters.WriterMinimum)] }));
        Assert.ThrowsAny<ArgumentException>(
            () => Plan(vault, kept with { Add = [new PassphraseSlotSpec("zebra crossing".ToCharArray(), "zebra", Kdf: KdfParameters.WriterMinimum)] }));
        Assert.ThrowsAny<ArgumentException>(
            () => Plan(vault, kept with { Add = [new PassphraseSlotSpec("zebra crossing".ToCharArray(), Kdf: TestVaults.Kdf)] }));
    }

    [Theory]
    [InlineData("hint_contains_current_passphrase")]
    [InlineData("hint_contains_new_passphrase")]
    [InlineData("kept_hint_contains_new_passphrase")]
    [InlineData("empty_new_passphrase")]
    [InlineData("kdf_below_writer_minimum")]
    public void Plan_KeptSlotChangeBreaksWriterRules_ArgumentExceptionBeforeAnyArgon2(string row)
    {
        _ = TestVaults.CreateNewBytes(out var vault, slots: [TestVaults.Slot(hint: "first pet")]);
        using (vault)
        {
            var slotId = vault.KeyBlock.Core.Slots.Single().SlotId;
            var kept = Kept(slotId, TestVaults.Passphrase);
            kept = row switch
            {
                "hint_contains_current_passphrase" => kept with { NewHint = "horse battery" },
                "hint_contains_new_passphrase" => kept with { NewPassphrase = "zebra crossing".ToCharArray(), NewHint = "zebra" },
                "kept_hint_contains_new_passphrase" => kept with { NewPassphrase = "first pet passphrase".ToCharArray() },
                "empty_new_passphrase" => kept with { NewPassphrase = [] },
                "kdf_below_writer_minimum" => kept with { NewKdf = new KdfParameters(32_768, 3, 1) },
                _ => throw new ArgumentOutOfRangeException(nameof(row)),
            };
            var kdf = new CountingKdf();

            Assert.ThrowsAny<ArgumentException>(() => ProtectionPlanner.Plan(vault, new ProtectionChange { Keep = [kept] }, kdf.Derive));

            Assert.Equal(0, kdf.Count);
        }
    }

    [Fact]
    public void Plan_LineageNotVerified_Refused()
    {
        using var tv = Build(new TestVaultOptions { ReIdThirdEpoch = true });
        var links = tv.KeyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();
        var pin = new LineagePin(2, LineageDigest.Compute(tv.Header.VaultId, links, 2));
        var locked = VaultFile.ReadLocked(new MemoryStream(tv.ToBytes()), pin);
        using var vault = locked.UnlockWithPassphrase(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase, CachedKdf);
        Assert.False(vault.IsLineageFullyVerified);
        var kdf = new CountingKdf();

        AssertRefused(ProtectionRefusal.LineageNotVerified, vault, new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)] }, kdf);

        Assert.Equal(0, kdf.Count);
    }

    [Fact]
    public void TryUnwrap_ReturnsSlotSecret_ThatRewrapsWithoutArgon2()
    {
        var random = new DeterministicRandom("try unwrap");
        var vaultId = Id16.NewUuidV4(random);
        var slotId = Id16.NewUuidV4(random);
        var evk1 = new byte[FormatLimits.EpochVerifyKeyLength];
        var evk2 = new byte[FormatLimits.EpochVerifyKeyLength];
        random.Fill(evk1);
        random.Fill(evk2);
        using var vdk = SecretBuffer.Allocate(32);
        random.Fill(vdk.Span);
        var kdf = new CountingKdf();
        var slot = PassphraseSlot.Create(
            slotId, TestVaults.Passphrase, "first pet", TestVaults.Kdf, vdk, vaultId, 1, evk1, random, bypass: WriterCheckBypass.KdfMinimum, deriveKey: kdf.Derive);

        using var unwrapped = slot.TryUnwrap(TestVaults.Passphrase, vaultId, 1, evk1, kdf.Derive, out var slotSecret);
        using var secret = slotSecret;

        Assert.NotNull(unwrapped);
        Assert.NotNull(secret);
        Assert.Equal(vdk.Span.ToArray(), unwrapped.Span.ToArray());
        Assert.Equal(ExpectedSecret(TestVaults.Passphrase, slot.KdfSalt, slot.Kdf), secret.Span.ToArray());
        Assert.Equal(2, kdf.Count);

        var rewrapped = PassphraseSlot.CreateFromSecret(slotId, slot.KdfSalt, slot.Kdf, "first pet", secret, new SlotBuildContext(vaultId, 2, evk2, vdk), random);

        Assert.Equal(2, kdf.Count);
        Assert.Equal(slot.KdfSalt.ToArray(), rewrapped.KdfSalt.ToArray());
        Assert.Equal("first pet", rewrapped.Hint);
        Assert.NotEqual(slot.WrapNonce.ToArray(), rewrapped.WrapNonce.ToArray());
        using var again = rewrapped.TryUnwrapVdk(TestVaults.Passphrase, vaultId, 2, evk2, kdf.Derive);
        Assert.NotNull(again);
        Assert.Equal(vdk.Span.ToArray(), again.Span.ToArray());
        using var wrong = rewrapped.TryUnwrap("wrong passphrase", vaultId, 2, evk2, kdf.Derive, out var noSecret);
        using var none = noSecret;
        Assert.Null(wrong);
        Assert.Null(none);
        Assert.Null(slot.TryUnwrapVdk(TestVaults.Passphrase, vaultId, 2, evk2, kdf.Derive));
    }

    [Fact]
    public void ProtectionChangeException_CarriesReasonSlotAndObjects()
    {
        var reasons = Enum.GetValues<ProtectionRefusal>();
        var messages = reasons.Select(static r => new ProtectionChangeException(r).Message).ToArray();
        Assert.Equal(reasons.Length, messages.Distinct(StringComparer.Ordinal).Count());
        var ex = new ProtectionChangeException(ProtectionRefusal.UnreadableQuarantined, objectIds: [OpaqueId]);
        Assert.Equal([OpaqueId], ex.ObjectIds);
        Assert.Null(ex.SlotId);
        Assert.Empty(new ProtectionChangeException(ProtectionRefusal.WrongPassphrase, OpaqueId).ObjectIds);
    }

    [Fact]
    public void Plan_BadNewHintOnSecondKeptSlot_RefusedBeforeAnyKdfRun()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [Alpha, Bravo] });
        using var vault = Open(tv, Alpha);
        var kdf = new CountingKdf();
        var change = new ProtectionChange
        {
            Keep = [Kept(SlotOf(tv, Alpha), Alpha), Kept(SlotOf(tv, Bravo), Bravo) with { NewHint = "bravo passphrase" }],
        };

        Assert.Throws<ArgumentException>(() => ProtectionPlanner.Plan(vault, change, kdf.Derive));

        Assert.Equal(0, kdf.Count);
    }

    [Theory]
    [InlineData("unchanged")]
    [InlineData("new_passphrase")]
    [InlineData("new_kdf")]
    public void Plan_WeakKeptSlot_RaisedWithNewSalt_NeverRefused(string change)
    {
        using var tv = TestVaults.Build();
        using var vault = Open(tv);
        var slotId = SlotOf(tv, TestVaults.Passphrase);
        var slot = (PassphraseSlot)tv.KeyBlock.Core.Slots.Single(s => s.SlotId == slotId);
        Assert.False(slot.Kdf.IsAllowedForWriters);
        Assert.True(slot.Kdf.IsWithinReaderBounds);
        var kept = Kept(slotId, TestVaults.Passphrase);
        kept = change switch
        {
            "unchanged" => kept,
            "new_passphrase" => kept with { NewPassphrase = "a new passphrase".ToCharArray() },
            "new_kdf" => kept with { NewKdf = StrongerKdf },
            _ => throw new ArgumentOutOfRangeException(nameof(change)),
        };
        var kdf = new CountingKdf();

        using var plan = ProtectionPlanner.Plan(vault, new ProtectionChange { Keep = [kept] }, kdf.Derive);

        var decision = Assert.Single(plan.KeptSlots);
        var expectedKdf = change == "new_kdf" ? StrongerKdf : KdfParameters.Default;
        Assert.Equal(expectedKdf, decision.Kdf);
        Assert.False(decision.KdfSalt.Span.SequenceEqual(slot.KdfSalt.Span));
        Assert.Equal(PassphraseSlot.MaxSaltLength, decision.KdfSalt.Length);
        Assert.Equal(2, kdf.Count);
        var passphrase = change == "new_passphrase" ? "a new passphrase" : TestVaults.Passphrase;
        Assert.Equal(ExpectedSecret(passphrase, decision.KdfSalt, expectedKdf), decision.SlotSecret.Span.ToArray());
        Assert.Equal([slotId], plan.ChangedSlotIds);
        Assert.Empty(plan.WeakSlotIds);
        Assert.False(plan.ReId);
    }

    [Fact]
    public void Plan_KeptSlotWithUnknownKdfId_RefusedWrongPassphraseWithoutKdf_RemovedWhenNotKept()
    {
        var rawId = Id16.Parse("c0c0c0c0-0000-4000-8000-000000000003");
        using var tv = Build(new TestVaultOptions { RawPassphraseSlots = [new TestRawPassphraseSlot(rawId, 3, KdfParameters.WriterMinimum)] });
        using var vault = Open(tv);
        var kdf = new CountingKdf();

        var ex = AssertRefused(ProtectionRefusal.WrongPassphrase, vault, new ProtectionChange { Keep = [Kept(rawId, TestVaults.Passphrase)] }, kdf);

        Assert.Equal(rawId, ex.SlotId);
        Assert.Equal(0, kdf.Count);
        using var plan = Plan(vault, new ProtectionChange { Keep = [Kept(SlotOf(tv, TestVaults.Passphrase), TestVaults.Passphrase)] });
        Assert.Equal([rawId], plan.RemovedSlotIds);
        Assert.True(plan.ReId);
    }

    [Fact]
    public void Plan_NewKdfEqualToCurrent_NoChange_EmptyHintAndLabelRemove()
    {
        var spec = new PassphraseSlotSpec(TestVaults.Passphrase.ToCharArray(), "first pet", "Laptop", KdfParameters.WriterMinimum);
        _ = TestVaults.CreateNewBytes(out var vault, slots: [spec]);
        using (vault)
        {
            var slot = (PassphraseSlot)vault.KeyBlock.Core.Slots.Single();
            var kdf = new CountingKdf();

            using (var same = ProtectionPlanner.Plan(vault, new ProtectionChange { Keep = [Kept(slot.SlotId, TestVaults.Passphrase) with { NewKdf = KdfParameters.WriterMinimum }] }, kdf.Derive))
            {
                var decision = Assert.Single(same.KeptSlots);
                Assert.Equal(slot.KdfSalt.ToArray(), decision.KdfSalt.ToArray());
                Assert.Equal("first pet", decision.Hint);
                Assert.Equal("Laptop", decision.Label);
                Assert.Empty(same.ChangedSlotIds);
                Assert.Equal(1, kdf.Count);
            }

            using var removed = Plan(vault, new ProtectionChange { Keep = [Kept(slot.SlotId, TestVaults.Passphrase) with { NewHint = string.Empty, Label = string.Empty }] });
            var cleared = Assert.Single(removed.KeptSlots);
            Assert.Null(cleared.Hint);
            Assert.Null(cleared.Label);
            Assert.Equal(slot.KdfSalt.ToArray(), cleared.KdfSalt.ToArray());
            Assert.Equal([slot.SlotId], removed.ChangedSlotIds);
        }
    }

    [Fact]
    public void Plan_Refused_EverySecretDerivedSoFarIsWiped()
    {
        using var tv = Build(new TestVaultOptions { Passphrases = [Alpha, Bravo] });
        using var vault = Open(tv, Alpha);

        var wrong = new RecordingKdf();
        var change = new ProtectionChange { Keep = [Kept(SlotOf(tv, Alpha), Alpha), Kept(SlotOf(tv, Bravo), "not bravo")] };
        AssertRefused(ProtectionRefusal.WrongPassphrase, vault, change, wrong.Derive);
        Assert.Equal(2, wrong.Returned.Count);

        var failing = new RecordingKdf { ThrowOnCall = 2 };
        var newPassphrase = new ProtectionChange { Keep = [Kept(SlotOf(tv, Alpha), Alpha) with { NewPassphrase = "a new passphrase".ToCharArray() }] };
        Assert.Throws<CryptographicException>(() => ProtectionPlanner.Plan(vault, newPassphrase, failing.Derive));
        Assert.Single(failing.Returned);

        foreach (var buffer in wrong.Returned.Concat(failing.Returned))
        {
            Assert.Throws<ObjectDisposedException>(() => buffer.Span.Length);
        }
    }

    private static ProtectionChangeException AssertRefused(ProtectionRefusal reason, UnlockedVault vault, ProtectionChange change, CountingKdf kdf)
        => AssertRefused(reason, vault, change, kdf.Derive);

    private static ProtectionChangeException AssertRefused(ProtectionRefusal reason, UnlockedVault vault, ProtectionChange change, KdfFunction deriveKey)
    {
        var ex = Assert.Throws<ProtectionChangeException>(() => ProtectionPlanner.Plan(vault, change, deriveKey).Dispose());
        Assert.Equal(reason, ex.Reason);
        return ex;
    }

    /// <summary>Builds a test vault whose passphrase slots use the writer minimum, so kept slots are not raised.</summary>
    private static TestVault Build(TestVaultOptions? options = null)
        => TestVaults.Build((options ?? new TestVaultOptions()) with { PassphraseKdf = KdfParameters.WriterMinimum });

    private static ProtectionPlan Plan(UnlockedVault vault, ProtectionChange change) => ProtectionPlanner.Plan(vault, change, CachedKdf);

    private static KeptPassphraseSlot Kept(Id16 slotId, string passphrase) => new(slotId, passphrase.ToCharArray());

    private static TestOpaqueSlot Opaque(long slotType)
    {
        switch (slotType)
        {
            case SlotTypes.X509:
            {
                var certificate = new byte[] { 1, 2, 3, 4 };
                TlvElement[] elements =
                [
                    TlvElement.OfBytes(0x0020, SHA256.HashData(certificate)),
                    TlvElement.OfInt64(0x0021, 1),
                    TlvElement.OfBytes(0x0022, new byte[384]),
                ];
                return new TestOpaqueSlot(OpaqueId, slotType, elements, new RecipientEntry(OpaqueId, Certificate: certificate));
            }

            case SlotTypes.OpenPgp:
            {
                TlvElement[] elements = [TlvElement.OfBytes(0x0040, new byte[20]), TlvElement.OfBytes(0x0041, new byte[64])];
                return new TestOpaqueSlot(OpaqueId, slotType, elements, new RecipientEntry(OpaqueId, PgpPublicKey: new byte[] { 9, 9 }));
            }

            default:
                return new TestOpaqueSlot(OpaqueId, slotType, [TlvElement.OfBytes(0x0010, new byte[] { 5 })], new RecipientEntry(OpaqueId, "future"));
        }
    }

    private static UnlockedVault Open(TestVault tv, string passphrase = TestVaults.Passphrase)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(tv.ToBytes()), TestVaults.Context("planner tests"));
        return locked.UnlockWithPassphrase(SlotOf(tv, passphrase), passphrase, CachedKdf);
    }

    private static Id16 SlotOf(TestVault tv, string passphrase)
    {
        var core = tv.KeyBlock.Core;
        foreach (var slot in core.Slots.OfType<PassphraseSlot>())
        {
            using var vdk = slot.TryUnwrapVdk(passphrase, tv.Header.VaultId, core.Epoch, core.EpochVerifyKey.Span, CachedKdf);
            if (vdk is not null)
            {
                return slot.SlotId;
            }
        }

        throw new InvalidOperationException("No slot opens with the passphrase.");
    }

    private static byte[] ExpectedSecret(string passphrase, ReadOnlyMemory<byte> salt, KdfParameters kdf)
    {
        using var material = PassphraseText.ToKeyMaterial(passphrase);
        using var secret = CachedKdf(material.Span, salt.Span, kdf, 32);
        return secret.Span.ToArray();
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

    /// <summary>Keeps every buffer it returns, so a test can check that they were wiped; throws on the given call.</summary>
    private sealed class RecordingKdf
    {
        private int _calls;

        public List<SecretBuffer> Returned { get; } = [];

        public int ThrowOnCall { get; init; }

        public SecretBuffer Derive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
        {
            if (++_calls == ThrowOnCall)
            {
                throw new CryptographicException("Derivation failed.");
            }

            var buffer = CachedKdf(password, salt, p, tagLength);
            Returned.Add(buffer);
            return buffer;
        }
    }

    /// <summary>Counts the key derivations a call runs.</summary>
    private sealed class CountingKdf
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public SecretBuffer Derive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
        {
            Interlocked.Increment(ref _count);
            return CachedKdf(password, salt, p, tagLength);
        }
    }
}
