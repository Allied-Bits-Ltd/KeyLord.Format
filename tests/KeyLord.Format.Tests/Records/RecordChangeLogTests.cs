// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Catalog;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Records;
using KeyLord.Format.Tests.Catalog;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;
using Xunit;

public class RecordChangeLogTests
{
    private static readonly VaultTimestamp Earlier = new(1_750_000_000_000L);
    private static readonly VaultTimestamp Now = new(1_800_000_000_000L);

    private static readonly string[] KeyThenPassword = ["ssh_key", "password"];

    private static readonly string[] ExpectedOrder =
        ["pkcs12.file", "ssh_key.public_key", "ssh_key.private_key", "ssh_key.public_key", "certificate.certificate"];

    [Fact]
    public void PublicKeySwapped_OneKeyChange_AndHistoryEntry()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1)));
        var edited = Record(Field("ssh_key", Ssh("P1", 2)));

        var result = Apply(stored, edited);

        var change = Assert.Single(result.KeyChanges);
        AssertChange(change, "ssh_key", "public_key", PublicFp(1), PublicFp(2));
        var item = Assert.Single(result.History);
        Assert.Equal(Now, item.ChangedAt);
        Assert.Same(stored.Fields[0], Assert.Single(item.Fields));
    }

    [Fact]
    public void PublicKeyCommentOnlyEdit_HistoryEntry_NoKeyChange()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1, comment: "alice")));
        var edited = Record(Field("ssh_key", Ssh("P1", 1, comment: "bob")));

        var result = Apply(stored, edited);

        Assert.Empty(result.KeyChanges);
        Assert.Same(stored.Fields[0], Assert.Single(Assert.Single(result.History).Fields));
    }

    [Fact]
    public void PassphrasePartChanged_HistoryEntry_NoKeyChange()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1, passphrase: "old")));
        var edited = Record(Field("ssh_key", Ssh("P1", 1, passphrase: "new")));

        var result = Apply(stored, edited);

        Assert.Empty(result.KeyChanges);
        Assert.Same(stored.Fields[0], Assert.Single(Assert.Single(result.History).Fields));
    }

    [Fact]
    public void CommentPartOnlyChanged_NoHistory_NoKeyChange()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1, keyComment: "old")));
        var edited = Record(Field("ssh_key", Ssh("P1", 1, keyComment: "new")));

        var result = Apply(stored, edited);

        Assert.Empty(result.KeyChanges);
        Assert.Empty(result.History);
    }

    [Fact]
    public void SshKeyFieldDeletedThenReAdded_PartByPartEntries()
    {
        var withKey = Record(Field("ssh_key", Ssh("P1", 1)));
        var without = Record();

        var deleted = Apply(withKey, without);
        var readded = Apply(deleted, withKey);

        Assert.Equal(2, deleted.KeyChanges.Count);
        AssertChange(deleted.KeyChanges[0], "ssh_key", "private_key", TextFp("P1"), null);
        AssertChange(deleted.KeyChanges[1], "ssh_key", "public_key", PublicFp(1), null);
        Assert.Equal(4, readded.KeyChanges.Count);
        AssertChange(readded.KeyChanges[2], "ssh_key", "private_key", null, TextFp("P1"));
        AssertChange(readded.KeyChanges[3], "ssh_key", "public_key", null, PublicFp(1));
    }

    [Fact]
    public void SshKeyFieldDeleted_HistoryHoldsDeletedValue()
    {
        var stored = Record(Field("title_text", new TextValue("x")), Field("ssh_key", Ssh("P1", 1, passphrase: "pw")));
        var edited = Record(Field("title_text", new TextValue("x")));

        var result = Apply(stored, edited);

        var item = Assert.Single(result.History);
        Assert.Same(stored.Fields[1], Assert.Single(item.Fields));
    }

    [Fact]
    public void SixtyFifthEntry_DropsOldest_Keeps64()
    {
        var log = Enumerable.Range(0, 64)
            .Select(static i => new KeyChange(new VaultTimestamp(i), "ssh_key", "public_key", PublicFp(100 + i), PublicFp(101 + i)))
            .ToArray();
        var stored = Record(Field("ssh_key", Ssh("P1", 1))) with { KeyChanges = log };
        var edited = Record(Field("ssh_key", Ssh("P1", 2)));

        var result = Apply(stored, edited);

        Assert.Equal(FormatLimits.MaxKeyChanges, result.KeyChanges.Count);
        Assert.Equal(new VaultTimestamp(1), result.KeyChanges[0].ChangedAt);
        Assert.Same(log[^1], result.KeyChanges[^2]);
        AssertChange(result.KeyChanges[^1], "ssh_key", "public_key", PublicFp(1), PublicFp(2));
    }

    [Fact]
    public void CallerSuppliedKeyChanges_Ignored()
    {
        var storedEntry = new KeyChange(Earlier, "ssh_key", "public_key", null, PublicFp(1));
        var storedUnknown = TlvElement.OfBytes(0x8101, new byte[] { 1, 2 });
        var stored = Record(Field("ssh_key", Ssh("P1", 1))) with { KeyChanges = [storedEntry], KeyChangesUnknownElements = [storedUnknown] };
        var edited = stored with
        {
            Title = "renamed",
            KeyChanges = [new KeyChange(Now, "ssh_key", "public_key", PublicFp(7), PublicFp(8))],
            KeyChangesUnknownElements = [TlvElement.OfBytes(0x8102, new byte[] { 3 })],
        };

        var result = Apply(stored, edited);

        Assert.Same(storedEntry, Assert.Single(result.KeyChanges));
        Assert.Same(storedUnknown, Assert.Single(result.KeyChangesUnknownElements));
        Assert.Equal("renamed", result.Title);
    }

    [Fact]
    public void PasswordChanged_HistoryItemWithOldPassword()
    {
        var oldItem = new HistoryItem(Earlier, [Field("password", new TextValue("older"))]);
        var stored = Record(Field("username", new TextValue("u")), Field("password", new TextValue("old"))) with { History = [oldItem] };
        var purged = Record(Field("username", new TextValue("u")), Field("password", new TextValue("new")));
        var kept = purged with { History = [oldItem] };

        var afterPurge = Apply(stored, purged);
        var afterKeep = Apply(stored, kept);

        var item = Assert.Single(afterPurge.History);
        Assert.Equal(Now, item.ChangedAt);
        var field = Assert.Single(item.Fields);
        Assert.Equal("password", field.FieldId);
        Assert.Equal(new TextValue("old"), field.Value);
        Assert.Equal(2, afterKeep.History.Count);
        Assert.Same(oldItem, afterKeep.History[0]);
        Assert.Empty(afterPurge.KeyChanges);
    }

    [Fact]
    public void NonHistoryFieldChanged_NoHistory()
    {
        var stored = Record(Field("username", new TextValue("old")), Field("password", new TextValue("same")));
        var edited = Record(Field("username", new TextValue("new")), Field("password", new TextValue("same")));

        var result = Apply(stored, edited);

        Assert.Empty(result.History);
        Assert.Empty(result.KeyChanges);
    }

    [Fact]
    public void ThirtyThreeHistoryFieldsChanged_TwoHistoryItems()
    {
        var ids = Enumerable.Range(0, 33).Select(static i => "h" + i.ToString("D2", CultureInfo.InvariantCulture)).ToArray();
        var catalog = CatalogTestSupport.Rebuild(
            CardCatalog.Default,
            registry: list => list.Concat(ids.Select(static id => new FieldRegistryEntry(id, StorageKind.Text, "field." + id, true, true, false))));
        var stored = Record(ids.Select(static id => Field(id, new TextValue("old " + id))).ToArray());
        var edited = Record(ids.Select(static id => Field(id, new TextValue("new " + id))).ToArray());

        var result = RecordChangeLog.Apply(stored, edited, catalog, Now);

        Assert.Equal(2, result.History.Count);
        Assert.Equal(FormatLimits.MaxFieldsPerHistoryItem, result.History[0].Fields.Count);
        Assert.Single(result.History[1].Fields);
        Assert.Equal(ids, result.History.SelectMany(static h => h.Fields).Select(static f => f.FieldId).ToArray());
        Assert.All(result.History, static h => Assert.Equal(Now, h.ChangedAt));
    }

    [Fact]
    public void HistoryAboveThousandItems_OldestDropped()
    {
        var items = Enumerable.Range(0, FormatLimits.MaxHistoryItems)
            .Select(static i => new HistoryItem(new VaultTimestamp(i), [Field("password", new TextValue("p" + i.ToString(CultureInfo.InvariantCulture)))]))
            .ToArray();
        var stored = Record(Field("password", new TextValue("old"))) with { History = items };
        var edited = Record(Field("password", new TextValue("new"))) with { History = items };

        var result = Apply(stored, edited);

        Assert.Equal(FormatLimits.MaxHistoryItems, result.History.Count);
        Assert.Same(items[1], result.History[0]);
        Assert.Equal(Now, result.History[^1].ChangedAt);
    }

    [Fact]
    public void KeyChangesWritten_EvenWithoutHistoryFlag_HistoryNot()
    {
        var catalog = CatalogTestSupport.WithRegistry(CardCatalog.Default, "ssh_key", static e => e with { History = false });
        var stored = Record(Field("ssh_key", Ssh("P1", 1, passphrase: "a")));
        var edited = Record(Field("ssh_key", Ssh("P2", 2, passphrase: "b")));

        var result = RecordChangeLog.Apply(stored, edited, catalog, Now);

        Assert.Empty(result.History);
        Assert.Equal(2, result.KeyChanges.Count);
        AssertChange(result.KeyChanges[0], "ssh_key", "private_key", TextFp("P1"), TextFp("P2"));
        AssertChange(result.KeyChanges[1], "ssh_key", "public_key", PublicFp(1), PublicFp(2));
    }

    [Fact]
    public void ReorderSshKeys_NoKeyChange()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1)), Field("ssh_key", Ssh("P2", 2)));
        var edited = Record(Field("ssh_key", Ssh("P2", 2)), Field("ssh_key", Ssh("P1", 1)));

        var result = Apply(stored, edited);

        Assert.Empty(result.KeyChanges);
        Assert.Empty(result.History);
    }

    [Fact]
    public void DeleteMiddleSshKey_OneRemovalOnly()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1)), Field("ssh_key", Ssh("P2", 2)), Field("ssh_key", Ssh("P3", 3)));
        var edited = Record(Field("ssh_key", Ssh("P1", 1)), Field("ssh_key", Ssh("P3", 3)));

        var result = Apply(stored, edited);

        Assert.Equal(2, result.KeyChanges.Count);
        AssertChange(result.KeyChanges[0], "ssh_key", "private_key", TextFp("P2"), null);
        AssertChange(result.KeyChanges[1], "ssh_key", "public_key", PublicFp(2), null);
        Assert.Same(stored.Fields[1], Assert.Single(Assert.Single(result.History).Fields));
    }

    [Fact]
    public void PublicKeySwappedPrivateKeyKept_PairedInOrder_PublicKeyRecorded()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", 1)), Field("ssh_key", Ssh("P2", 2)));
        var edited = Record(Field("ssh_key", Ssh("P2", 2)), Field("ssh_key", Ssh("P1", 3)));

        var result = Apply(stored, edited);

        AssertChange(Assert.Single(result.KeyChanges), "ssh_key", "public_key", PublicFp(1), PublicFp(3));
        Assert.Same(stored.Fields[0], Assert.Single(Assert.Single(result.History).Fields));
    }

    [Fact]
    public void SshKeyWithoutPublicKey_MatchedByPrivateKey()
    {
        var stored = Record(Field("ssh_key", Ssh("P1", null)), Field("ssh_key", Ssh("P2", null)));
        var edited = Record(Field("ssh_key", Ssh("P2", null)), Field("ssh_key", Ssh("P1", null)));

        var pairs = KeyValueMatcher.Pair(FieldFormat.SshKey, Values(stored), Values(edited));
        var result = Apply(stored, edited);

        Assert.Equal(new (int?, int?)[] { (0, 1), (1, 0) }, pairs);
        Assert.Empty(result.KeyChanges);
        Assert.Empty(result.History);
    }

    [Fact]
    public void TwoCertificatesSharingChain_ChainNotUsedForMatching()
    {
        var chain = new BinaryValue(new byte[] { 9, 9, 9 });
        var stored = Record(Field("certificate", Cert(1, chain)), Field("certificate", Cert(2, chain)));
        var edited = Record(Field("certificate", Cert(3, chain)), Field("certificate", Cert(1, chain)));

        var pairs = KeyValueMatcher.Pair(FieldFormat.X509Certificate, Values(stored), Values(edited));
        var result = Apply(stored, edited);

        Assert.Equal(new (int?, int?)[] { (0, 1), (1, 0) }, pairs);
        AssertChange(Assert.Single(result.KeyChanges), "certificate", "certificate", SHA256.HashData(CertBytes(2)), SHA256.HashData(CertBytes(3)));
    }

    [Fact]
    public void ValidKeyFieldBecomesMalformed_CountsAsRemoved()
    {
        var malformed = new MalformedGroupValue(MalformedGroupReason.DuplicatePartId, TlvElement.OfContainer(0x0015, []));
        var stored = Record(Field("ssh_key", Ssh("P1", 1)));
        var edited = Record(Field("ssh_key", malformed));

        var result = Apply(stored, edited);

        Assert.Equal(2, result.KeyChanges.Count);
        AssertChange(result.KeyChanges[0], "ssh_key", "private_key", TextFp("P1"), null);
        AssertChange(result.KeyChanges[1], "ssh_key", "public_key", PublicFp(1), null);
        Assert.Same(stored.Fields[0], Assert.Single(Assert.Single(result.History).Fields));
    }

    [Fact]
    public void KeyChangeOrder_FieldOrder_ThenPairsRemovalsAdditions_ThenParts()
    {
        var stored = Record(
            Field("pkcs12", Pkcs12(1)),
            Field("ssh_key", Ssh("P1", 1)),
            Field("ssh_key", Ssh("P2", 2)));
        var edited = Record(
            Field("ssh_key", Ssh("P1", 3)),
            Field("certificate", Cert(1, null)),
            Field("pkcs12", Pkcs12(2)));

        var result = Apply(stored, edited);

        Assert.Equal(
            ExpectedOrder,
            result.KeyChanges.Select(static c => c.FieldId + "." + c.PartId).ToArray());
        AssertChange(result.KeyChanges[1], "ssh_key", "public_key", PublicFp(1), PublicFp(3));
        AssertChange(result.KeyChanges[2], "ssh_key", "private_key", TextFp("P2"), null);
    }

    [Fact]
    public void Save_UpdateRecordWithKeyChange_PersistedAndReopened()
    {
        using var tv = TestVaults.Build();
        var recordId = tv.Add(tv.Info(ObjectKind.Record), RecordFixtures.SshRecord(TestKeyMaterial.SshKey(1)));
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var stored = (RecordBody)vault.Find(recordId)!.Body;

        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Fields = [new RecordField("ssh_key", TestKeyMaterial.SshKey(2))] });
        using var destination = new MemoryStream();
        vault.Save(changes, TestVaults.Writer(), destination);
        using var reopened = RecordFixtures.Open(destination.ToArray());

        var body = (RecordBody)reopened.Find(recordId)!.Body;
        var saved = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);
        Assert.Equal(2, body.KeyChanges.Count);
        AssertChange(body.KeyChanges[0], "ssh_key", "private_key", TextFp(TestKeyMaterial.OpenSshPrivate(1)), TextFp(TestKeyMaterial.OpenSshPrivate(2)));
        AssertChange(body.KeyChanges[1], "ssh_key", "public_key", SHA256.HashData(TestKeyMaterial.Ed25519Blob(1)), SHA256.HashData(TestKeyMaterial.Ed25519Blob(2)));
        Assert.All(body.KeyChanges, c => Assert.Equal(saved, c.ChangedAt));
        var item = Assert.Single(body.History);
        Assert.Equal(saved, item.ChangedAt);
        Assert.Equal(TestKeyMaterial.OpenSshPrivate(1), PartText(Assert.Single(item.Fields).Value, "private_key"));
        Assert.Equal(2, ((RecordBody)vault.Find(recordId)!.Body).KeyChanges.Count);
    }

    [Fact]
    public void ForgedHistoryItem_Dropped_PurgeKept()
    {
        var first = new HistoryItem(new VaultTimestamp(1), [Field("password", new TextValue("p1"))]);
        var second = new HistoryItem(new VaultTimestamp(2), [Field("password", new TextValue("p2"))]);
        var stored = Record(Field("password", new TextValue("old"))) with { History = [first, second] };
        var forged = new HistoryItem(new VaultTimestamp(3), [Field("password", new TextValue("planted"))]);
        var rebuilt = new HistoryItem(second.ChangedAt, second.Fields.ToArray());
        var edited = Record(Field("password", new TextValue("new"))) with { History = [forged, rebuilt, forged] };

        var result = Apply(stored, edited);

        Assert.Equal(2, result.History.Count);
        Assert.Same(second, result.History[0]);
        Assert.Equal(Now, result.History[1].ChangedAt);
        Assert.Equal(new TextValue("old"), Assert.Single(result.History[1].Fields).Value);
    }

    [Fact]
    public void ReorderedHistoryItems_OnlyStoredOrderKept()
    {
        var first = new HistoryItem(new VaultTimestamp(1), [Field("password", new TextValue("p1"))]);
        var second = new HistoryItem(new VaultTimestamp(2), [Field("password", new TextValue("p2"))]);
        var stored = Record(Field("username", new TextValue("u"))) with { History = [first, second] };
        var edited = stored with { History = [second, first] };

        var result = Apply(stored, edited);

        Assert.Same(second, Assert.Single(result.History));
    }

    [Fact]
    public void Save_AddRecord_CallerLogsIgnored()
    {
        using var tv = TestVaults.Build();
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var body = RecordFixtures.SshRecord(TestKeyMaterial.SshKey(1)) with
        {
            History = [new HistoryItem(Earlier, [Field("password", new TextValue("planted"))])],
            HistoryUnknownElements = [TlvElement.OfBytes(0x8103, new byte[] { 5 })],
            KeyChanges = [new KeyChange(Earlier, "ssh_key", "public_key", PublicFp(7), PublicFp(1))],
            KeyChangesUnknownElements = [TlvElement.OfBytes(0x8104, new byte[] { 6 })],
        };

        var changes = vault.BeginChanges();
        var id = changes.AddRecord(body, null);
        using var reopened = SaveAndReopen(vault, changes);

        var saved = (RecordBody)reopened.Find(id)!.Body;
        AssertLogsEmpty(saved);
        Assert.Equal(TestKeyMaterial.Ed25519Line(1), PartText(saved.Fields[0].Value, "public_key"));
    }

    [Fact]
    public void Save_UpdateOfRecordAddedInSameChangeSet_LogsEmpty()
    {
        using var tv = TestVaults.Build();
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        var id = changes.AddRecord(RecordFixtures.SshRecord(TestKeyMaterial.SshKey(1)), null);
        changes.Update(id, RecordFixtures.SshRecord(TestKeyMaterial.SshKey(2)) with
        {
            History = [new HistoryItem(Earlier, [Field("password", new TextValue("planted"))])],
            KeyChanges = [new KeyChange(Earlier, "ssh_key", "public_key", PublicFp(7), PublicFp(2))],
            KeyChangesUnknownElements = [TlvElement.OfBytes(0x8104, new byte[] { 6 })],
        });
        using var reopened = SaveAndReopen(vault, changes);

        var saved = (RecordBody)reopened.Find(id)!.Body;
        AssertLogsEmpty(saved);
        Assert.Equal(TestKeyMaterial.Ed25519Line(2), PartText(saved.Fields[0].Value, "public_key"));
    }

    [Fact]
    public void Save_UpdateOfRecordAddedInSameChangeSet_UndecodableKeyRefused()
    {
        using var tv = TestVaults.Build();
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());

        var changes = vault.BeginChanges();
        var id = changes.AddRecord(RecordFixtures.SshRecord(TestKeyMaterial.SshKey(1)), null);
        var pasted = new GroupValue([new GroupPart("private_key", new TextValue(TestKeyMaterial.OpenSshPrivate(1))), new GroupPart("public_key", new TextValue("hunter2"))]);
        changes.Update(id, RecordFixtures.SshRecord(pasted));
        using var destination = new MemoryStream();
        var ex = Assert.Throws<EditRefusedException>(() => vault.Save(changes, TestVaults.Writer(), destination));

        Assert.Equal(EditRefusal.UndecodableKeyValue, ex.Reason);
        Assert.Equal(id, ex.ObjectId);
    }

    [Fact]
    public void Save_TwoUpdatesOfOneRecord_LogRelativeToStoredVersion()
    {
        using var tv = TestVaults.Build();
        var storedBody = RecordFixtures.SshRecord(TestKeyMaterial.SshKey(1)) with
        {
            Fields = [new RecordField("ssh_key", TestKeyMaterial.SshKey(1)), Field("password", new TextValue("a"))],
        };
        var recordId = tv.Add(tv.Info(ObjectKind.Record), storedBody);
        tv.RefreshDeviceState();
        using var vault = RecordFixtures.Open(tv.ToBytes());
        var stored = (RecordBody)vault.Find(recordId)!.Body;

        var changes = vault.BeginChanges();
        changes.Update(recordId, stored with { Fields = [new RecordField("ssh_key", TestKeyMaterial.SshKey(2)), Field("password", new TextValue("b"))] });
        changes.Update(recordId, stored with { Fields = [new RecordField("ssh_key", TestKeyMaterial.SshKey(3)), Field("password", new TextValue("c"))] });
        using var reopened = SaveAndReopen(vault, changes);

        var body = (RecordBody)reopened.Find(recordId)!.Body;
        Assert.Equal(2, body.KeyChanges.Count);
        AssertChange(body.KeyChanges[0], "ssh_key", "private_key", TextFp(TestKeyMaterial.OpenSshPrivate(1)), TextFp(TestKeyMaterial.OpenSshPrivate(3)));
        AssertChange(body.KeyChanges[1], "ssh_key", "public_key", PublicFp(1), PublicFp(3));
        var item = Assert.Single(body.History);
        Assert.Equal(KeyThenPassword, item.Fields.Select(static f => f.FieldId).ToArray());
        Assert.Equal(new TextValue("a"), item.Fields[1].Value);
        Assert.Equal(TestKeyMaterial.OpenSshPrivate(1), PartText(item.Fields[0].Value, "private_key"));
    }

    private static UnlockedVault SaveAndReopen(UnlockedVault vault, VaultChangeSet changes)
    {
        using var destination = new MemoryStream();
        vault.Save(changes, TestVaults.Writer(), destination);
        return RecordFixtures.Open(destination.ToArray());
    }

    private static void AssertLogsEmpty(RecordBody body)
    {
        Assert.Empty(body.History);
        Assert.Empty(body.HistoryUnknownElements);
        Assert.Empty(body.KeyChanges);
        Assert.Empty(body.KeyChangesUnknownElements);
    }

    private static RecordBody Apply(RecordBody stored, RecordBody edited) => RecordChangeLog.Apply(stored, edited, CardCatalog.Default, Now);

    private static RecordBody Record(params RecordField[] fields) =>
        new("t", Earlier, Earlier, null, "kl.server", null, fields, [], null, null, []);

    private static RecordField Field(string id, FieldValue value) => new(id, value);

    private static IReadOnlyList<FieldValue> Values(RecordBody body) => body.Fields.Select(static f => f.Value).ToArray();

    private static GroupValue Ssh(string privateKey, int? publicSeed, string comment = "c", string? passphrase = null, string? keyComment = null)
    {
        var parts = new List<GroupPart> { new("private_key", new TextValue(privateKey)) };
        if (publicSeed is { } seed)
        {
            parts.Add(new GroupPart("public_key", new TextValue(TestKeyMaterial.Ed25519Line(seed, comment))));
        }

        if (passphrase is not null)
        {
            parts.Add(new GroupPart("passphrase", new TextValue(passphrase)));
        }

        if (keyComment is not null)
        {
            parts.Add(new GroupPart("comment", new TextValue(keyComment)));
        }

        return new GroupValue(parts.OrderBy(static p => p.PartId, StringComparer.Ordinal).ToArray());
    }

    private static byte[] CertBytes(int n) => TestKeyMaterial.Bytes(20, n);

    private static GroupValue Cert(int n, BinaryValue? chain)
    {
        var parts = new List<GroupPart> { new("certificate", new BinaryValue(CertBytes(n))) };
        if (chain is not null)
        {
            parts.Add(new GroupPart("chain", chain));
        }

        return new GroupValue(parts);
    }

    private static GroupValue Pkcs12(int n) =>
        new([new GroupPart("file", new BinaryValue(TestKeyMaterial.Bytes(30, n))), new GroupPart("password", new TextValue("pw"))]);

    private static byte[] PublicFp(int seed) => SHA256.HashData(TestKeyMaterial.Ed25519Blob(seed));

    private static byte[] TextFp(string text) => SHA256.HashData(Encoding.UTF8.GetBytes(text));

    private static string PartText(FieldValue value, string partId) =>
        ((TextValue)((GroupValue)value).Parts.Single(p => p.PartId == partId).Value).Value;

    private static void AssertChange(KeyChange change, string fieldId, string partId, byte[]? oldFingerprint, byte[]? newFingerprint)
    {
        Assert.Equal(fieldId, change.FieldId);
        Assert.Equal(partId, change.PartId);
        Assert.Equal(oldFingerprint, change.OldFingerprint?.ToArray());
        Assert.Equal(newFingerprint, change.NewFingerprint?.ToArray());
    }
}
