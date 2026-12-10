// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Catalog;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class KeyChangeAuditTests
{
    private const string Server = "kl.server";
    private const string SshKeyCard = "kl.ssh_key";

    private static readonly VaultTimestamp Earlier = new(1_750_000_000_000L);

    [Fact]
    public void Audit_DescendantWithMatchingKeyChange_ChangedNoAlert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(2)], Kc(1, 2));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("ssh_key", 0, "public_key")], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_DescendantWithoutKeyChange_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(2)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantLostEarlierEntry_Alert()
    {
        var earlier = Kc(null, 1);
        var held = Record(Server, [Pk(1)], earlier);
        var newer = Record(Server, [Pk(2)], Kc(1, 2));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantLostEntryWithoutKeyChange_Alert()
    {
        var held = Record(Server, [Pk(1)], Kc(null, 1));
        var newer = Record(Server, [Pk(1)]);

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantAtCapDroppedOldest_NoAlert()
    {
        var fillers = Enumerable.Range(0, FormatLimits.MaxKeyChanges).Select(Filler).ToArray();
        var held = Record(Server, [Pk(1)], fillers);
        var newer = Record(Server, [Pk(2)], [.. fillers.Skip(1), Kc(1, 2)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantDroppedOldestBelowCap_Alert()
    {
        var fillers = Enumerable.Range(0, 10).Select(Filler).ToArray();
        var held = Record(Server, [Pk(1)], fillers);
        var newer = Record(Server, [Pk(2)], [.. fillers.Skip(1), Kc(1, 2)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantTwoChainedChanges_AtoBthenBtoC_NoAlert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(3)], Kc(1, 2), Kc(2, 3));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantBrokenChain_AtoBthenDtoC_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(3)], Kc(1, 2), Kc(4, 3));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantChainOutOfAppendedOrder_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(3)], Kc(2, 3), Kc(1, 2));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantEntryForOtherPart_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(2)], new KeyChange(Earlier, "ssh_key", "private_key", Fp(1), Fp(2)));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_TwoKeysAddedInOneEdit_EachValueConsumesItsEntry_NoAlert()
    {
        var held = Record(Server, []);
        var newer = Record(Server, [Pk(1), Pk(2)], Kc(null, 1), Kc(null, 2));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("ssh_key", 0, "public_key"), new ChangedKeyPart("ssh_key", 1, "public_key")], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_TwoKeysAddedWithOneEntry_Alert()
    {
        var held = Record(Server, []);
        var newer = Record(Server, [Pk(1), Pk(2)], Kc(null, 1));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_DeadEndEntryCannotApply_Alert()
    {
        // Replayed in order, 1->2 and 2->3 leave {3}; the last entry, 1->9, then finds no 1 to remove.
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(3)], Kc(1, 2), Kc(2, 3), Kc(1, 9));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_ReplayRemovedThenChanged_AtoAbsentBtoC_Holds()
    {
        var held = Record(Server, [Pk(1), Pk(2)]);
        var newer = Record(Server, [Pk(3)], Kc(1, null), Kc(2, 3));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_ReplayChangedThenReAdded_AtoBAbsentToA_Holds()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(2), Pk(1)], Kc(1, 2), Kc(null, 1));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_ReplayNoEntriesKeyChanged_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(2)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_ReplayOldFingerprintNotPresent_Alert()
    {
        var held = Record(Server, [Pk(1), Pk(2)]);
        var newer = Record(Server, [Pk(1), Pk(3)], Kc(4, 3), Kc(2, null));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_ReplayFinalMultisetDiffersFromNewer_Alert()
    {
        var held = Record(Server, [Pk(1), Pk(2)]);
        var newer = Record(Server, [Pk(3), Pk(2)], Kc(1, 4));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_ReplaySameKeyTwice_EachOccurrenceCounted()
    {
        // Held holds key 1 twice; one entry changes one occurrence to 2, so {1, 1} becomes {1, 2}.
        var held = Record(Server, [Pk(1), Pk(1)]);
        var holds = Descendant(held, Record(Server, [Pk(1), Pk(2)], Kc(1, 2)));
        var tooMany = Descendant(held, Record(Server, [Pk(1), Pk(2)], Kc(1, 2), Kc(1, 3), Kc(3, 1), Kc(1, 2)));

        Assert.False(holds.Alert);
        Assert.True(tooMany.Alert);
    }

    [Fact]
    public void Audit_UnchangedFieldWithEntryThatCannotApply_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], Kc(7, 1));

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_UnchangedFieldWithRoundTrip_Holds()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], Kc(1, 2), Kc(2, 1));

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_FieldOverMaxCount_StillChecked()
    {
        var held = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4), Pk(5)]);
        var newer = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4), Pk(6)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("ssh_key", 4, "public_key")], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_FieldOverMaxCountWithMatchingEntry_Holds()
    {
        var held = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4), Pk(5)]);
        var newer = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4), Pk(6)], Kc(5, 6));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_FieldAtMaxCount_Checked()
    {
        var held = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4)]);
        var newer = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(6)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_OnlyNewerOverMaxCount_StillChecked()
    {
        var held = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4)]);
        var newer = Record(Server, [Pk(1), Pk(2), Pk(3), Pk(4), Pk(5)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("ssh_key", 4, "public_key")], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_CardChanged_CheckedWhateverTheCard()
    {
        // Two values are within kl.server's maximum of 4, but over kl.ssh_key's, whose ssh_key is not repeatable.
        var heldOnServer = Record(Server, [Pk(1), Pk(2)]);
        var newerOnSshKeyCard = Record(SshKeyCard, [Pk(1), Pk(3)]);
        var heldOnSshKeyCard = Record(SshKeyCard, [Pk(1), Pk(2)]);
        var newerOnServer = Record(Server, [Pk(1), Pk(3)]);
        var withinBoth = Record(SshKeyCard, [Pk(1)]);
        var changedWithinBoth = Record(Server, [Pk(3)]);

        Assert.True(Descendant(heldOnServer, newerOnSshKeyCard).Alert);
        Assert.True(Descendant(heldOnSshKeyCard, newerOnServer).Alert);
        Assert.True(Descendant(withinBoth, changedWithinBoth).Alert);
    }

    [Fact]
    public void Audit_NonRepeatableFieldWithTwoValues_StillChecked()
    {
        var held = Record(SshKeyCard, [Pk(1), Pk(2)]);
        var newer = Record(SshKeyCard, [Pk(1), Pk(3)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_NonRepeatableFieldWithOneValue_Checked()
    {
        var held = Record(SshKeyCard, [Pk(1)]);
        var newer = Record(SshKeyCard, [Pk(3)]);

        var verdict = Descendant(held, newer);

        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_JunkEntryForFieldNeitherVersionHolds_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], Filler(1));

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_AddedThenRemovedInFieldNeitherVersionHolds_Holds()
    {
        var added = new KeyChange(Earlier, "pkcs12", "file", null, Fp(5));
        var removed = new KeyChange(Earlier, "pkcs12", "file", Fp(5), null);
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], added, removed);

        var verdict = Descendant(held, newer);

        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_EntryForPartThatIsNotKeyBearing_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], new KeyChange(Earlier, "ssh_key", "comment", null, Fp(9)));

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_EntryForPartUnknownToTheFormat_Alert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], new KeyChange(Earlier, "ssh_key", "not_a_part", Fp(1), Fp(1)));

        Assert.True(Descendant(held, newer).Alert);
    }

    [Theory]
    [InlineData("password")]
    [InlineData("key_text")]
    [InlineData("not_in_registry")]
    public void Audit_EntryForFieldWithoutGroupFormat_Alert(string fieldId)
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], new KeyChange(Earlier, fieldId, "file", Fp(1), Fp(1)));

        Assert.True(Descendant(held, newer).Alert);
    }

    [Fact]
    public void Audit_AtCapWithHeldEntriesKept_JunkEntryAppended_Alert()
    {
        var fillers = Enumerable.Range(0, FormatLimits.MaxKeyChanges).Select(Filler).ToArray();
        var held = Record(Server, [Pk(1)], fillers);
        var newer = Record(Server, [Pk(1)], [.. fillers.Skip(1), Filler(999)]);

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.True(verdict.Alert);
    }

    [Fact]
    public void Audit_FieldOnlyInNewerVersion_ReplayedFromEmpty()
    {
        var held = Record(Server, []);
        var added = Record(Server, [Pk(2)], Kc(null, 2));
        var addedWithoutEntry = Record(Server, [Pk(2)]);

        Assert.False(Descendant(held, added).Alert);
        Assert.True(Descendant(held, addedWithoutEntry).Alert);
    }

    [Fact]
    public void Audit_JunkEntryInConflictWinner_NoAlert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(1)], Filler(1));

        var verdict = KeyChangeAudit.Compare(held, newer, CardCatalog.Default, newerDescendsFromHeld: false);

        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_JunkEntryHeldAlready_NotReplayedAgain()
    {
        var held = Record(Server, [Pk(1)], Filler(1));
        var newer = Record(Server, [Pk(2)], Filler(1), Kc(1, 2));

        Assert.False(Descendant(held, newer).Alert);
    }

    [Fact]
    public void Audit_KeyTextChanged_ChangedKeyNoAlert()
    {
        var held = Record(SshKeyCard, [Pk(1)]) with { Fields = [new RecordField("ssh_key", Pk(1)), new RecordField("key_text", new TextValue("abc"))] };
        var newer = held with { Fields = [new RecordField("ssh_key", Pk(1)), new RecordField("key_text", new TextValue("abd"))] };

        var verdict = Descendant(held, newer);
        var unchanged = Descendant(held, held with { Title = "other" });

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("key_text", 0, string.Empty)], verdict.ChangedParts);
        Assert.False(unchanged.ChangedKey);
        Assert.Empty(unchanged.ChangedParts);
    }

    [Fact]
    public void Audit_KeyTextRemoved_ChangedKey()
    {
        var held = Record(SshKeyCard, []) with { Fields = [new RecordField("key_text", new TextValue("abc"))] };
        var newer = held with { Fields = [] };

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("key_text", 0, string.Empty)], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_DescendantRemovedThenReAdded_AbsentStepsInChain_NoAlert()
    {
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, [Pk(2)], Kc(1, null), Kc(null, 2));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_DescendantKeyRemoved_EntryToAbsent_NoAlert()
    {
        var held = Record(Server, [Pk(1), Pk(2)]);
        var newer = Record(Server, [Pk(1)], Kc(2, null));

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("ssh_key", 1, "public_key")], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_CapRemovedAllHeldEntries_MarkOnlyNoAlert()
    {
        var held = Record(Server, [Pk(1)], Enumerable.Range(0, 10).Select(Filler).ToArray());
        var newer = Record(Server, [Pk(2)], Enumerable.Range(100, FormatLimits.MaxKeyChanges).Select(Filler).ToArray());

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_HeldListEmpty_NewerAtCapAfterBulkEdit_MarkOnlyNoAlert()
    {
        // 70 keys added in one edit: the writer keeps only the newest 64 entries, so the first 6 additions have no entry.
        var keys = Enumerable.Range(1, 70).ToArray();
        var held = Record(Server, []);
        var newer = Record(Server, keys.Select(static k => Pk(k)).ToArray(), keys.Skip(6).Select(static k => Kc(null, k)).ToArray());

        var verdict = Descendant(held, newer);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    [Fact]
    public void Audit_HeldListEmpty_NewerBelowCap_StillChecked()
    {
        var held = Record(Server, []);
        var newer = Record(Server, [Pk(1), Pk(2)], Kc(null, 2));

        Assert.True(Descendant(held, newer).Alert);
    }

    [Fact]
    public void Audit_PartialOverlapAtCap_StillChecked()
    {
        var fillers = Enumerable.Range(0, FormatLimits.MaxKeyChanges).Select(Filler).ToArray();
        var held = Record(Server, [Pk(1)], fillers);
        var newer = Record(Server, [Pk(2)], [.. fillers.Skip(1), Kc(3, 2)]);

        Assert.True(Descendant(held, newer).Alert);
    }

    [Fact]
    public void Audit_CommentOnlyPublicKeyEdit_NothingMarked()
    {
        var held = Record(Server, [Pk(1, "alice")]);
        var newer = Record(Server, [Pk(1, "bob")]);

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Empty(verdict.ChangedParts);
    }

    [Fact]
    public void Audit_ConflictWinnerWithoutKeyChange_ChangedNoAlert()
    {
        var held = Record(Server, [Pk(1)], Kc(null, 1));
        var newer = Record(Server, [Pk(2)]);

        var verdict = KeyChangeAudit.Compare(held, newer, CardCatalog.Default, newerDescendsFromHeld: false);

        Assert.True(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Equal([new ChangedKeyPart("ssh_key", 0, "public_key")], verdict.ChangedParts);
    }

    [Fact]
    public void Audit_UndecodablePublicKey_SameFingerprintOnBothSides()
    {
        var held = Record(Server, [Group(("comment", "old"), ("public_key", "not a key"))]);
        var newer = Record(Server, [Group(("comment", "new"), ("public_key", "not a key"))]);
        var changed = Record(Server, [Group(("comment", "new"), ("public_key", "not a key either"))]);

        var verdict = Descendant(held, newer);
        var other = KeyChangeAudit.Compare(held, changed, CardCatalog.Default, newerDescendsFromHeld: false);

        Assert.False(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.True(other.ChangedKey);
    }

    [Fact]
    public void Audit_ReorderedSshKeys_NothingMarked()
    {
        var held = Record(Server, [Pk(1), Pk(2)]);
        var newer = Record(Server, [Pk(2, "moved"), Pk(1)]);

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.False(verdict.Alert);
        Assert.Empty(verdict.ChangedParts);
    }

    [Fact]
    public void Audit_MalformedGroupReplacingKey_CountsAsRemoved()
    {
        var malformed = new MalformedGroupValue(MalformedGroupReason.DuplicatePartId, KeyLord.Format.Tlv.TlvElement.OfContainer(0x0015, []));
        var held = Record(Server, [Pk(1)]);
        var newer = Record(Server, []) with { Fields = [new RecordField("ssh_key", malformed)] };

        var withEntry = Descendant(held, newer with { KeyChanges = [Kc(1, null)] });
        var withoutEntry = Descendant(held, newer);

        Assert.True(withEntry.ChangedKey);
        Assert.False(withEntry.Alert);
        Assert.True(withoutEntry.Alert);
    }

    [Fact]
    public void Audit_UnknownField_NoKeyBearingParts()
    {
        var held = Record(Server, []) with { Fields = [new RecordField("not_in_registry", Pk(1))] };
        var newer = held with { Fields = [new RecordField("not_in_registry", Pk(2))] };

        var verdict = Descendant(held, newer);

        Assert.False(verdict.ChangedKey);
        Assert.False(verdict.Alert);
    }

    private static KeyChangeVerdict Descendant(RecordBody held, RecordBody newer) =>
        KeyChangeAudit.Compare(held, newer, CardCatalog.Default, newerDescendsFromHeld: true);

    private static RecordBody Record(string card, IReadOnlyList<GroupValue> keys, params KeyChange[] keyChanges) =>
        new("t", Earlier, Earlier, null, card, null, keys.Select(static k => new RecordField("ssh_key", k)).ToArray(), [], null, null, [])
        {
            KeyChanges = keyChanges,
        };

    private static GroupValue Pk(int seed, string comment = "c") =>
        new([new GroupPart("public_key", new TextValue(TestKeyMaterial.Ed25519Line(seed, comment)))]);

    private static GroupValue Group(params (string PartId, string Text)[] parts) =>
        new(parts.Select(static p => new GroupPart(p.PartId, new TextValue(p.Text))).ToArray());

    private static byte[] Fp(int seed) => SHA256.HashData(TestKeyMaterial.Ed25519Blob(seed));

    private static KeyChange Kc(int? oldSeed, int? newSeed) => new(
        Earlier,
        "ssh_key",
        "public_key",
        oldSeed is { } o ? Fp(o) : (ReadOnlyMemory<byte>?)null,
        newSeed is { } n ? Fp(n) : (ReadOnlyMemory<byte>?)null);

    /// <summary>An entry for another field, never used by a path in these tests.</summary>
    private static KeyChange Filler(int n) => new(
        new VaultTimestamp(n),
        "pkcs12",
        "file",
        SHA256.HashData(Encoding.ASCII.GetBytes("old " + n)),
        SHA256.HashData(Encoding.ASCII.GetBytes("new " + n)));
}
