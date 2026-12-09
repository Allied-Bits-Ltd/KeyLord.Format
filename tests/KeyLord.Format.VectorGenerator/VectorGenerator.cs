// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.VectorGenerator;

using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using KeyLord.Format.Catalog;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Text;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;

/// <summary>
/// Generates the published test vectors from fixed seeds, a fixed clock and the public save API. The tests only read the
/// committed files; this program is the only thing that writes them.
/// </summary>
internal static class VectorGenerator
{
    private const string SeedPrefix = "KeyLord v4 test vector ";
    private const string WriterName = "KeyLord.Format test vectors";
    private const string WriterVersion = "vectors 1.0";
    private const string T7Passphrase = "t7 base passphrase";

    private static readonly DateTimeOffset Clock = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly Id16 DeviceA = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000001");

    private static readonly Id16 DeviceB = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000002");

    private static readonly KdfParameters WriterKdf = new(65_536, 3, 1);

    private static readonly KdfParameters ReaderMinimumKdf = new(19_456, 2, 1);

    private static readonly UTF8Encoding Utf8 = new(false);

    private static VaultTimestamp Stamp => VaultTimestamp.FromDateTimeOffset(Clock);

    /// <summary>Generates every vector file.</summary>
    /// <returns>The relative path (with <c>/</c> separators) to the content of each file.</returns>
    public static IReadOnlyDictionary<string, byte[]> Generate()
    {
        if (Stamp.UnixMilliseconds != 1_767_225_600_000)
        {
            throw new InvalidOperationException("The vector clock is not 2026-01-01T00:00:00Z.");
        }

        var files = new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
        AddT1(files);
        AddT4(files);
        AddT5(files);
        AddT5a(files);
        AddT7(files);
        return files;
    }

    private static void AddT1(IDictionary<string, byte[]> files)
    {
        const string nfc = "Gr\u00fc\u00dfe, J\u00fcrgen";
        const string hint = "Name of the first pet";
        var nfd = nfc.Normalize(NormalizationForm.FormD);
        var salt = TestBytes.Seq(0, 32);
        var vaultId = Id16.Parse("0f1e2d3c-4b5a-4968-8776-8594a3b2c1d0");
        var slotId = Id16.Parse("11111111-2222-4333-8444-555555555555");
        var vdk = TestBytes.Seq(0x20, 32);
        var vdkPrime = TestBytes.Seq(0x40, 32);
        var nonce = TestBytes.Seq(0xa0, 12);
        var evk1 = EpochKey(vdk, vaultId, 1);
        var password = Utf8.GetBytes(nfc);

        byte[] secret;
        using (var s = Argon2id.Derive(password, salt, WriterKdf, 32))
        {
            secret = s.Span.ToArray();
        }

        SecretBuffer Cached(ReadOnlySpan<byte> pw, ReadOnlySpan<byte> sa, KdfParameters p, int length)
        {
            if (!pw.SequenceEqual(password) || !sa.SequenceEqual(salt) || p != WriterKdf || length != 32)
            {
                throw new InvalidOperationException("The slot was not built from the vector inputs.");
            }

            return SecretBuffer.CopyOf(secret);
        }

        T1Case MakeCase(string name, string? caseHint, string passphrase)
        {
            using var vdkBuffer = SecretBuffer.CopyOf(vdk);
            var slot = PassphraseSlot.Create(
                slotId,
                passphrase,
                caseHint,
                WriterKdf,
                vdkBuffer,
                vaultId,
                1,
                evk1,
                new FixedRandom(nonce),
                keepSalt: salt,
                bypass: WriterCheckBypass.None,
                deriveKey: Cached);
            var context = SlotContext.Compute(vaultId, 1, evk1, slot);
            using var kek = KeyDerivation.Kek(secret, vaultId, context);
            var opened = new byte[32];
            if (!Aead.TryOpen(kek.Span, nonce, slot.WrappedVdk.Span, context, opened) || !opened.AsSpan().SequenceEqual(vdk))
            {
                throw new InvalidOperationException("The slot does not unwrap.");
            }

            return new T1Case(
                name,
                caseHint,
                Hex(password),
                Hex(evk1),
                Hex(slot.PublicSlotData()),
                Hex(context),
                Hex(secret),
                Hex(kek.Span),
                Hex(slot.WrappedVdk.Span));
        }

        // The hinted slot is built from the composed passphrase, the other from the decomposed one: both give the same bytes.
        var hinted = MakeCase("hinted", hint, nfc);
        var plain = MakeCase("no_hint", null, nfd);
        if (hinted.S != plain.S || hinted.P != plain.P)
        {
            throw new InvalidOperationException("The normalization forms gave different key material.");
        }

        var hintedSlot = new PassphraseSlot(slotId, KdfIds.Argon2id, salt, WriterKdf, hint, nonce, Convert.FromHexString(hinted.WrappedVdk), []);
        var forkEvk = EpochKey(vdkPrime, vaultId, 2);
        var forkContext = SlotContext.Compute(vaultId, 2, forkEvk, hintedSlot);
        using var forkKek = KeyDerivation.Kek(secret, vaultId, forkContext);
        var forkOpened = new byte[32];
        if (Aead.TryOpen(forkKek.Span, nonce, hintedSlot.WrappedVdk.Span, forkContext, forkOpened))
        {
            throw new InvalidOperationException("The slot unwrapped in the fork core.");
        }

        using (var attempt = hintedSlot.TryUnwrapVdk(nfc, vaultId, 2, forkEvk, Cached))
        {
            if (attempt is not null)
            {
                throw new InvalidOperationException("The slot unwrapped in the fork core.");
            }
        }

        var fingerprint = VaultFingerprint.Compute(vaultId, evk1);
        var document = new T1File(
            "Passphrase slot (SlotType 1): Argon2id, S, KEK and WrappedVdk for a fixed non-ASCII passphrase, with and without a hint, "
            + "the same slot copied into a forked core of the next epoch, and the vault fingerprint.",
            new T1Inputs(
                nfc,
                nfd,
                Hex(salt),
                new KdfModel(WriterKdf.MemoryKiB, WriterKdf.Iterations, WriterKdf.Parallelism),
                vaultId.ToString(),
                1,
                Hex(vdk),
                slotId.ToString(),
                Hex(nonce)),
            [hinted, plain],
            new T1Fork(
                "The hinted slot, bytes unchanged, evaluated in a forked core of epoch 2 with another epoch verify key. It must not unwrap.",
                2,
                Hex(vdkPrime),
                Hex(forkEvk),
                Hex(forkContext),
                Hex(forkKek.Span),
                false),
            new T1Fingerprint(vaultId.ToString(), Hex(evk1), Hex(fingerprint.Bytes.Span), fingerprint.ToDigits()));
        files["t1-passphrase-slot.json"] = Serialize(document, VectorJsonContext.Default.T1File);
    }

    private static void AddT4(IDictionary<string, byte[]> files)
    {
        var random = new DeterministicRandom(SeedPrefix + "T4");
        var vdk = Fill(random, 32);
        var vaultId = Id16.NewUuidV4(random);
        var keyBlockId = Id16.Random(random);
        var objectId = Id16.NewUuidV4(random);
        var changeId = Id16.Random(random);
        var nonce = Fill(random, 12);
        var coreDigest = Fill(random, 32);
        var prevCoreDigest = Fill(random, 32);
        var signerVdk = Fill(random, 32);
        var deviceId = Id16.NewUuidV4(random);
        const uint epoch = 7;

        var body = new RecordBody(
            "Example login",
            Stamp,
            Stamp,
            null,
            "kl.login",
            1,
            [new RecordField("username", new TextValue("alice@example.com")), new RecordField("password", new TextValue("correct horse"))],
            [],
            null,
            null,
            []);
        var info = new ObjectInfo(ObjectKind.Record, 1, deviceId, Stamp, [], null, WriterVersion, null);
        var plaintext = ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body));

        using var keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(vdk), vaultId, epoch);
        var sealedObject = SealedObject.Seal(keys, keyBlockId, objectId, changeId, plaintext, new FixedRandom(nonce));
        if (!sealedObject.TryUnseal(keys, out var unsealed) || !unsealed.AsSpan().SequenceEqual(plaintext))
        {
            throw new InvalidOperationException("The sealed object does not unseal.");
        }

        using var objectKey = keys.ObjectKey(objectId, changeId);
        using var epochSeed = KeyDerivation.EpochSeed(vdk, vaultId, epoch);
        using var conflictKey = keys.ConflictKey();
        using var idKey = keys.IdKey();
        var idKeyCommit = KeyDerivation.IdKeyCommit(idKey.Span);
        var evk = keys.EpochKey.PublicKey;
        using var signer = EpochKeyPair.Derive(signerVdk, vaultId, epoch - 1);
        var message = LinkMessage.Build(vaultId, epoch, coreDigest, evk, prevCoreDigest, true, idKeyCommit);
        var signature = signer.SignDeterministic(message);
        if (!EpochKeyPair.Verify(signer.PublicKey, message, signature))
        {
            throw new InvalidOperationException("The link signature does not verify.");
        }

        var document = new T4File(
            "Object sealing with every input fixed, and the keys, derived identifiers, key block identifier and lineage link of the same epoch.",
            new T4Inputs(Hex(vdk), vaultId.ToString(), epoch, keyBlockId.ToString(), objectId.ToString(), changeId.ToString(), Hex(nonce), Hex(plaintext)),
            new T4Outputs(
                Hex(objectKey.Span),
                Hex(ObjectAad.Build(vaultId, objectId, changeId, keyBlockId, epoch)),
                Hex(sealedObject.Bytes.Span),
                Hex(sealedObject.ComputeSealedDigest())),
            new T4Derivations(
                Hex(epochSeed.Span),
                Hex(evk),
                Hex(conflictKey.Span),
                Hex(idKey.Span),
                new T4DerivedIds(
                    DerivedIds.EpochRecipients(keys).ToString(),
                    DerivedIds.ReIdKeyHistory(keys).ToString(),
                    DerivedIds.DeletedShard(keys, 0).ToString(),
                    new T4DeviceStateId(deviceId.ToString(), DerivedIds.DeviceState(keys, deviceId).ToString())),
                Hex(idKeyCommit),
                new T4KeyBlock(Hex(coreDigest), KeyDerivation.KeyBlockId(coreDigest).ToString()),
                new T4Link(epoch, Hex(coreDigest), Hex(evk), Hex(prevCoreDigest), true, Hex(idKeyCommit), epoch - 1, Hex(signerVdk), Hex(signer.PublicKey), Hex(message), Hex(signature))));
        files["t4-object-sealing.json"] = Serialize(document, VectorJsonContext.Default.T4File);
    }

    private static void AddT5(IDictionary<string, byte[]> files)
    {
        const string passphrase = "correct horse battery staple";
        var context = Context(SeedPrefix + "T5");
        var writerA = new WriterIdentity(DeviceA, WriterName, WriterVersion, "Device A");
        var writerB = new WriterIdentity(DeviceB, WriterName, WriterVersion, "Device B");

        using var created = new MemoryStream();
        using var vaultA = VaultFile.CreateNew(
            new NewVaultSpec([new PassphraseSlotSpec(passphrase.ToCharArray(), null, "Test passphrase", WriterKdf)], "Small vault"),
            writerA,
            created,
            context,
            WriterCheckBypass.None);

        var content1 = new byte[1_000];
        for (var i = 0; i < content1.Length; i++)
        {
            content1[i] = (byte)(i % 251);
        }

        var content2 = new byte[2_621_440];
        for (var i = 0; i < content2.Length; i++)
        {
            content2[i] = (byte)((i * 31) % 251);
        }

        // Device A, first save.
        var first = vaultA.BeginChanges();
        var personal = first.AddFolder(new FolderBody("Personal", Stamp, Stamp, null), null);
        var work = first.AddFolder(new FolderBody("Work", Stamp, Stamp, null), null);
        var mail = first.AddRecord(
            Record("Mail login", "kl.login", [Text("username", "alice@example.com"), Text("password", "hunter2")]),
            personal);
        first.AddRecord(
            Record("Build server", "kl.server", [Text("hostname", "build.example.com"), Text("username", "builder")]) with
            {
                CustomFields = [new CustomField("Recovery code", true, new TextValue("7391-2284-0016"))],
            },
            work);
        var notes = first.AddRecord(Record("Notes with attachment", "kl.note", []) with { Notes = "The attachment is replaced by a larger file." }, null);
        var temporary = first.AddRecord(Record("Temporary", "kl.login", [Text("username", "temp")]), personal);
        var attachment = first.AddAttachment(notes, "notes.bin", new MemoryStream(content1), "application/octet-stream");
        using var saved1 = new MemoryStream();
        vaultA.Save(first, writerA, saved1);

        // Device A, second save: a larger attachment (three chunks and a deleted-set shard) and a deleted record (a tombstone).
        var second = vaultA.BeginChanges();
        second.ReplaceAttachmentContent(attachment, new MemoryStream(content2));
        second.Delete(temporary);
        using var saved2 = new MemoryStream();
        vaultA.Save(second, writerA, saved2);

        // Device B reopens the file and edits one title.
        var locked = VaultFile.ReadLocked(new MemoryStream(saved2.ToArray()), context);
        using var vaultB = locked.UnlockWithPassphrase(locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId, passphrase);
        var third = vaultB.BeginChanges();
        var mailBody = (RecordBody)vaultB.Find(mail)!.Body;
        third.Update(mail, mailBody with { Title = "Mail login (edited)", Modified = Stamp });
        using var saved3 = new MemoryStream();
        vaultB.Save(third, writerB, saved3);
        files["t5-small-vault.klv"] = saved3.ToArray();

        var objects = vaultB.Objects.OrderBy(static o => o.ObjectId).ToArray();
        var listed = objects.Select(o => new T5Object(
            o.ObjectId.ToString(),
            (long)o.Kind,
            o.Kind.ToString(),
            o.Info.Parent?.ToString(),
            o.ChangeId.ToString(),
            o.Body switch { FolderBody f => f.Title, RecordBody r => r.Title, _ => null },
            (o.Body as AttachmentBody)?.Name,
            o.Body is TombstoneBody t ? (long)t.PreviousKind : null,
            Hex(vaultB.FullManifest.Objects.Single(e => e.ObjectId == o.ObjectId).SealedDigest.Span))).ToArray();
        var attachmentBody = (AttachmentBody)vaultB.Find(attachment)!.Body;
        var counts = new T5Counts(
            Count(ObjectKind.Folder),
            Count(ObjectKind.Record),
            objects.Select(static o => o.Body).OfType<RecordBody>().Sum(static r => r.CustomFields.Count),
            Count(ObjectKind.Attachment),
            Count(ObjectKind.AttachmentChunk),
            Count(ObjectKind.Tombstone),
            Count(ObjectKind.DeletedSetShard),
            Count(ObjectKind.DeviceState),
            Count(ObjectKind.EpochRecipients));
        var counterA = vaultB.DeviceStates.Single(s => s.DeviceId == DeviceA).State.Counter;
        var counterB = vaultB.DeviceStates.Single(s => s.DeviceId == DeviceB).State.Counter;
        if (counts != new T5Counts(2, 3, 1, 1, 3, 1, 1, 2, 1) || objects.Length != 14 || vaultB.Manifest.Revision != 4 || counterA != 3 || counterB != 1
            || vaultB.Quarantined.Count != 0 || attachmentBody.Chunks.Count != 3 || attachmentBody.Size != content2.Length)
        {
            throw new InvalidOperationException("The small vault does not have the content the vector promises.");
        }

        var document = new T5File(
            "A small vault made by two devices in three saves: 2 folders, 3 records (one with a custom field), a 2.5 MiB attachment in 3 chunks, "
            + "a tombstone, a deleted-set shard, 2 device states, the epoch recipients and the manifest.",
            passphrase,
            new KdfModel(WriterKdf.MemoryKiB, WriterKdf.Iterations, WriterKdf.Parallelism),
            vaultB.Manifest.Revision,
            objects.Length,
            counts,
            [new T5Device(DeviceA.ToString(), counterA), new T5Device(DeviceB.ToString(), counterB)],
            new T5Attachment(attachment.ToString(), attachmentBody.Name, attachmentBody.Size, Hex(attachmentBody.Sha256.Span), attachmentBody.Chunks.Select(static c => c.ToString()).ToArray()),
            listed);
        files["t5-small-vault.json"] = Serialize(document, VectorJsonContext.Default.T5File);

        int Count(ObjectKind kind) => objects.Count(o => o.Kind == kind);
    }

    private static void AddT5a(IDictionary<string, byte[]> files)
    {
        const string passphrase = "correct horse battery staple";
        var context = Context(SeedPrefix + "T5a");
        var writer = new WriterIdentity(DeviceA, WriterName, WriterVersion, "Device A");

        var cases = new List<CardCase>
        {
            new(
                "unknown_card",
                "A record of a card this reader does not know: every field is shown masked and read-only.",
                "Unknown card",
                "kl.future_card",
                [
                    new ExpectedField(Text("username", "alice"), FieldPlacement.UnknownCard, true, false, false),
                    new ExpectedField(new RecordField("port", new IntegerValue(22)), FieldPlacement.UnknownCard, true, false, false),
                ]),
            new(
                "unknown_field",
                "A field the catalog does not know, on a known card.",
                "Unknown field",
                "kl.login",
                [new ExpectedField(Text("future_field", "value"), FieldPlacement.OtherUnknownField, true, false, false)]),
            new(
                "kind_mismatch",
                "A password stored as an Integer: the stored kind does not match the registry.",
                "Kind mismatch",
                "kl.login",
                [new ExpectedField(new RecordField("password", new IntegerValue(1)), FieldPlacement.OtherKindMismatch, true, false, false)]),
            new(
                "duplicated_field",
                "A non-repeatable field stored twice: only the first is editable.",
                "Duplicated field",
                "kl.login",
                [
                    new ExpectedField(Text("username", "alice"), FieldPlacement.Card, false, true, true),
                    new ExpectedField(Text("username", "bob"), FieldPlacement.Card, false, false, true),
                ]),
            new(
                "restriction_violation",
                "A cvv of five digits breaks the card's restriction; it loads unchanged and stays on the card.",
                "Restriction violation",
                "kl.payment_card",
                [new ExpectedField(Text("cvv", "12345"), FieldPlacement.Card, true, true, false)]),
            new(
                "card_change",
                "A kl.login record saved again as kl.server: url is no longer declared by the card; username and password still are.",
                "Card change",
                "kl.server",
                [
                    new ExpectedField(Text("url", "https://example.com"), FieldPlacement.OtherRegistryField, false, false, false),
                    new ExpectedField(Text("username", "alice"), FieldPlacement.Card, false, true, true),
                    new ExpectedField(Text("password", "hunter2"), FieldPlacement.Card, true, true, false),
                ]),
        };

        using var created = new MemoryStream();
        using var vault = VaultFile.CreateNew(
            new NewVaultSpec([new PassphraseSlotSpec(passphrase.ToCharArray(), null, null, WriterKdf)]),
            writer,
            created,
            context,
            WriterCheckBypass.None);

        var first = vault.BeginChanges();
        var ids = new Dictionary<string, Id16>(StringComparer.Ordinal);
        foreach (var c in cases)
        {
            var card = c.Name == "card_change" ? "kl.login" : c.CardType;
            ids[c.Name] = first.AddRecord(Record(c.Title, card, c.Fields.Select(static f => f.Field).ToArray()), null);
        }

        using var saved1 = new MemoryStream();
        vault.Save(first, writer, saved1);

        var second = vault.BeginChanges();
        var changed = (RecordBody)vault.Find(ids["card_change"])!.Body;
        second.Update(ids["card_change"], changed with { CardType = "kl.server" });
        using var saved2 = new MemoryStream();
        vault.Save(second, writer, saved2);
        files["t5a-cards.klv"] = saved2.ToArray();

        var documentCases = new List<T5aCase>();
        foreach (var c in cases)
        {
            var record = (RecordBody)vault.Find(ids[c.Name])!.Body;
            var classified = RecordFieldClassifier.Classify(record, CardCatalog.Default);
            if (record.CardType != c.CardType || classified.Count != c.Fields.Count)
            {
                throw new InvalidOperationException($"Card case {c.Name} was not stored as listed.");
            }

            for (var i = 0; i < classified.Count; i++)
            {
                var expected = c.Fields[i];
                if (classified[i].Placement != expected.Placement
                    || classified[i].Masked != expected.Masked
                    || classified[i].Editable != expected.Editable
                    || classified[i].Searchable != expected.Searchable)
                {
                    throw new InvalidOperationException($"Card case {c.Name}, field {i}: the classifier disagrees with the listed expectation.");
                }
            }

            documentCases.Add(new T5aCase(
                c.Name,
                c.Description,
                c.Title,
                c.CardType,
                c.Fields.Select(static f => new T5aField(
                    f.Field.FieldId,
                    f.Field.Value.Kind.ToString(),
                    f.Field.Value switch { TextValue t => t.Value, IntegerValue n => n.Value.ToString(CultureInfo.InvariantCulture), _ => throw new InvalidOperationException() },
                    f.Placement.ToString(),
                    f.Masked,
                    f.Editable,
                    f.Searchable)).ToArray()));
        }

        var document = new T5aFile(
            "Card handling: an unknown card, an unknown field, a kind mismatch, a duplicated non-repeatable field, a restriction violation and a card change, one record each.",
            passphrase,
            new KdfModel(WriterKdf.MemoryKiB, WriterKdf.Iterations, WriterKdf.Parallelism),
            documentCases);
        files["t5a-cards.json"] = Serialize(document, VectorJsonContext.Default.T5aFile);
    }

    private static void AddT7(IDictionary<string, byte[]> files)
    {
        const string t7Seed = SeedPrefix + "T7";
        var kdfModel = new KdfModel(ReaderMinimumKdf.MemoryKiB, ReaderMinimumKdf.Iterations, ReaderMinimumKdf.Parallelism);
        var cases = new List<T7Case>();

        void Add(string name, string baseName, string description, string stage, string expected, byte[] file, T7Observed? observed = null)
        {
            var path = $"t7-negative/{(cases.Count + 1).ToString("D2", CultureInfo.InvariantCulture)}-{name}.klv";
            files[path] = file;
            cases.Add(new T7Case(path, baseName, description, stage, expected, observed));
        }

        // Base A: a passphrase vault with a hint, the reader-minimum Argon2id parameters and one record.
        var (baseA, vaultA) = CreateVault(
            t7Seed + " base A",
            "blue door",
            WriterCheckBypass.KdfMinimum,
            changes => changes.AddRecord(Record("T7 record", "kl.login", [Text("username", "alice")]), null));
        using (vaultA)
        {
            files["t7-base-a.klv"] = baseA;
            var layout = Layout(baseA);
            var recordId = vaultA.Objects.Single(static o => o.Kind == ObjectKind.Record).ObjectId.ToArray();
            var record = layout.Objects.Single(o => o.Id.AsSpan().SequenceEqual(recordId));

            // Header.
            Add("header-magic", "A", "Flip bit 0 of the first magic byte.", "read", "Corrupt", Flip(baseA, 0));
            Add("header-format-major", "A", "Flip bit 0 of format_major.", "read", "UnsupportedVersion", Flip(baseA, 4));
            Add("header-format-minor", "A", "Change format_minor from 0 to 1.", "unlock", "Tampered", Flip(baseA, 5));
            Add("header-length", "A", "Flip bit 0 of header_length.", "read", "Corrupt", Flip(baseA, 6));
            Add("header-flag-bit-8", "A", "Set the critical flag bit 8.", "read", "UnsupportedVersion", Flip(baseA, 9));
            Add("header-flag-bit-1", "A", "Set the informational flag bit 1.", "unlock", "Tampered", Flip(baseA, 8, 1));
            Add("header-flag-bit-0", "A", "Set flag bit 0 (attribution present) although there is no attribution.", "read", "Corrupt", Flip(baseA, 8));
            Add("header-reserved", "A", "Flip bit 0 of the reserved field.", "read", "Corrupt", Flip(baseA, 10));
            Add("header-vault-id", "A", "Flip bit 0 of the first vault_id byte.", "read", "Tampered", Flip(baseA, 12));
            var longer = (byte[])baseA.Clone();
            BinaryPrimitives.WriteUInt32LittleEndian(longer.AsSpan(28), BinaryPrimitives.ReadUInt32LittleEndian(baseA.AsSpan(28)) + 1);
            Add("header-keyblock-length", "A", "Add 1 to keyblock_length.", "read", "Corrupt", longer);

            // Core.
            Add("core-epoch-bit-1", "A", "Flip bit 1 of the core Epoch (1 becomes 3).", "read", "Tampered", Flip(baseA, Locate(baseA, Core(), Tag(1)), 1));
            Add("core-created", "A", "Flip bit 0 of the core Created time.", "read", "Tampered", Flip(baseA, Locate(baseA, Core(), Tag(2))));
            Add("core-epoch-verify-key", "A", "Flip bit 0 of the core EpochVerifyKey.", "read", "Tampered", Flip(baseA, Locate(baseA, Core(), Tag(3))));
            var tooHigh = (byte[])baseA.Clone();
            BinaryPrimitives.WriteInt64LittleEndian(tooHigh.AsSpan(Locate(baseA, Core(), Tag(1))), 1L << 32);
            Add("core-epoch-2-pow-32", "A", "Set the core Epoch to 2^32.", "read", "Corrupt", tooHigh);

            // Lineage link (base A has one link).
            Add("link-epoch-bit-1", "A", "Flip bit 1 of the link Epoch (1 becomes 3).", "read", "Tampered", Flip(baseA, Locate(baseA, Lineage(), Link(0), Tag(1)), 1));
            Add("link-core-digest", "A", "Flip bit 0 of the link CoreDigest.", "read", "Tampered", Flip(baseA, Locate(baseA, Lineage(), Link(0), Tag(2))));
            Add("link-epoch-verify-key", "A", "Flip bit 0 of the link EpochVerifyKey.", "read", "Tampered", Flip(baseA, Locate(baseA, Lineage(), Link(0), Tag(3))));
            Add("link-prev-core-digest", "A", "Flip bit 0 of the link PrevCoreDigest (all zero for epoch 1).", "read", "Tampered", Flip(baseA, Locate(baseA, Lineage(), Link(0), Tag(4))));
            Add("link-signature", "A", "Flip bit 0 of the link LinkSignature.", "read", "Tampered", Flip(baseA, Locate(baseA, Lineage(), Link(0), Tag(5))));

            // Slot. The core bytes change, so the core digest no longer matches the head link.
            foreach (var (name, tag, bit, description) in new (string, ushort, int, string)[]
                     {
                         ("slot-slot-id", 0x0001, 0, "Flip bit 0 of the SlotId."),
                         ("slot-slot-type", 0x0002, 1, "Flip bit 1 of the SlotType (1 becomes 3)."),
                         ("slot-wrap-nonce", 0x0003, 0, "Flip bit 0 of the WrapNonce."),
                         ("slot-wrapped-vdk", 0x0004, 0, "Flip bit 0 of the WrappedVdk."),
                         ("slot-kdf-id", 0x0010, 0, "Flip bit 0 of the KdfId (2 becomes 3)."),
                         ("slot-kdf-salt", 0x0011, 0, "Flip bit 0 of the KdfSalt."),
                         ("slot-memory-kib", 0x0012, 0, "Flip bit 0 of MemoryKiB."),
                         ("slot-iterations", 0x0013, 0, "Flip bit 0 of Iterations."),
                         ("slot-parallelism", 0x0014, 0, "Flip bit 0 of Parallelism."),
                         ("slot-hint", 0x0015, 0, "Flip bit 0 of the first Hint byte."),
                     })
            {
                Add(name, "A", description, "read", "Tampered", Flip(baseA, Locate(baseA, Core(), Slot(0), Tag(tag)), bit));
            }

            // Object header of the record.
            Add("object-object-id", "A", "Flip bit 0 of the object_id of the record.", "unlock", "Tampered", Flip(baseA, record.Offset));
            Add("object-change-id", "A", "Flip bit 0 of the change_id of the record.", "unlock", "Tampered", Flip(baseA, record.Offset + 16));
            Add("object-keyblock-id", "A", "Flip bit 0 of the keyblock_id of the record.", "unlock", "Tampered", Flip(baseA, record.Offset + 32));
            Add("object-epoch", "A", "Flip bit 0 of the epoch of the record.", "unlock", "Tampered", Flip(baseA, record.Offset + 48));
            Add("object-sealed-length-bit-30", "A", "Flip bit 30 of the sealed_length of the record.", "unlock", "Corrupt", Flip(baseA, record.Offset + 55, 6));
            Add("object-nonce", "A", "Flip bit 0 of the nonce of the record.", "unlock", "Tampered", Flip(baseA, record.Offset + 56));

            // Manifest.
            var manifest = layout.ManifestStart;
            Add("manifest-object-id", "A", "Flip bit 0 of the manifest object_id (no longer zero).", "unlock", "Tampered", Flip(baseA, manifest));
            Add("manifest-change-id", "A", "Flip bit 0 of the manifest change_id.", "unlock", "Tampered", Flip(baseA, manifest + 16));
            Add("manifest-keyblock-id", "A", "Flip bit 0 of the manifest keyblock_id.", "unlock", "Tampered", Flip(baseA, manifest + 32));
            Add("manifest-epoch", "A", "Flip bit 0 of the manifest epoch.", "unlock", "Tampered", Flip(baseA, manifest + 48));
            Add("manifest-nonce", "A", "Flip bit 0 of the manifest nonce.", "unlock", "Tampered", Flip(baseA, manifest + 56));
            Add("manifest-ciphertext", "A", "Flip bit 0 of the first ciphertext byte of the manifest (it covers every encrypted manifest field).", "unlock", "Tampered", Flip(baseA, manifest + 68));
            Add(
                "manifest-key-block-digest",
                "A",
                "The manifest is sealed again with bit 0 of its KeyBlockDigest flipped.",
                "unlock",
                "Tampered",
                ResealManifest(vaultA, baseA, root => root.Select(static e => e.Tag == 2 ? TlvElement.OfBytes(2, FlipCopy(e.Value.ToArray(), 0)) : e).ToList()));
            Add(
                "manifest-revision-missing",
                "A",
                "The manifest is sealed again without VaultInfo/Revision.",
                "unlock",
                "Corrupt",
                ResealManifest(
                    vaultA,
                    baseA,
                    root => root.Select(static e => e.Tag == 1 ? TlvElement.OfContainer(1, e.Children.Where(static c => c.Tag != 1).Select(static c => c.Detach())) : e).ToList()));
            Add(
                "manifest-unknown-critical-tag",
                "A",
                "The manifest is sealed again with an unknown critical root tag while format_minor is 0.",
                "unlock",
                "Corrupt",
                ResealManifest(vaultA, baseA, root => [.. root, TlvElement.OfBytes(0x0010, new byte[] { 1 })]));
            Add(
                "manifest-object-id-zero",
                "A",
                "The manifest is sealed again with ObjectId 0 in its first entry of Objects.",
                "unlock",
                "Corrupt",
                ResealManifest(vaultA, baseA, ZeroFirstObjectId));

            // Objects.
            Add("objects-swapped", "A", "The first two objects of the file are swapped.", "unlock", "Tampered", Rebuild(baseA, layout, [layout.Objects[1], layout.Objects[0], .. layout.Objects.Skip(2)]));
            Add("objects-removed", "A", "The record object is removed from the file.", "unlock", "Tampered", Rebuild(baseA, layout, layout.Objects.Where(o => !o.Id.AsSpan().SequenceEqual(recordId)).ToArray()));
            var random = vaultA.Context.Random;
            var extra = VaultAssembler.SealObject(
                vaultA.Keys,
                vaultA.KeyBlock.KeyBlockId,
                Id16.NewUuidV4(random),
                Id16.Random(random),
                new ObjectInfo(ObjectKind.Folder, 1, DeviceA, Stamp, [], null, WriterVersion, null),
                new FolderBody("Unlisted folder", Stamp, Stamp, null),
                [],
                random);
            Add("objects-appended", "A", "A valid object that the manifest does not list is appended to the file.", "unlock", "Tampered", [.. baseA, .. extra.Bytes.Span]);
        }

        // Base B: two epochs; the epoch-2 core and link have ReId set and an IdKeyCommit; the Kind 9 object is present.
        byte[] baseB;
        using (var tvB = TestVaults.Build(new TestVaultOptions { Seed = t7Seed + " base B", Passphrases = [T7Passphrase], ReIdSecondEpoch = true, Clock = Clock }))
        {
            baseB = tvB.ToBytes();
        }

        files["t7-base-b.klv"] = baseB;
        Add("core-reid-cleared", "B", "Epoch-2 core: ReId 1 becomes 0 while IdKeyCommit is still present.", "read", "Corrupt", Flip(baseB, Locate(baseB, Core(), Tag(5))));
        Add("core-id-key-commit", "B", "Flip bit 0 of the epoch-2 core IdKeyCommit.", "read", "Tampered", Flip(baseB, Locate(baseB, Core(), Tag(6))));
        Add("link-reid-cleared", "B", "Epoch-2 link: ReId 1 becomes 0 while IdKeyCommit is still present.", "read", "Corrupt", Flip(baseB, Locate(baseB, Lineage(), Link(1), Tag(6))));
        Add("link-id-key-commit", "B", "Flip bit 0 of the epoch-2 link IdKeyCommit.", "read", "Tampered", Flip(baseB, Locate(baseB, Lineage(), Link(1), Tag(7))));

        // Base C: base A's passphrase slot and a type-2 slot with its epoch-recipients entry.
        var slotId = Id16.Parse("b0b0b0b0-0000-4000-8000-000000000002");
        var certificate = TestBytes.Seq(0x30, 300);
        TestVaultOptions OptionsC(byte[] certificateInRecipients) => new()
        {
            Seed = t7Seed + " base C",
            Passphrases = [T7Passphrase],
            Clock = Clock,
            OpaqueSlots =
            [
                new TestOpaqueSlot(
                    slotId,
                    SlotTypes.X509,
                    [
                        TlvElement.OfBytes(0x0020, SHA256.HashData(certificate)),
                        TlvElement.OfInt64(0x0021, 2),
                        TlvElement.OfBytes(0x0023, TestBytes.Seq(0x60, 65)),
                    ],
                    new RecipientEntry(slotId, "Smart card", certificateInRecipients)),
            ],
        };

        using (var tvC = TestVaults.Build(OptionsC(certificate)))
        {
            files["t7-base-c.klv"] = tvC.ToBytes();
        }

        var wrongCertificate = (byte[])certificate.Clone();
        wrongCertificate[^1] ^= 1;
        using (var tvC = TestVaults.Build(OptionsC(wrongCertificate)))
        {
            Add(
                "recipient-cert-hash-mismatch",
                "C",
                "The type-2 slot's CertSha256 is not the SHA-256 of the Certificate in its epoch-recipients entry.",
                "unlock",
                "Tampered",
                tvC.ToBytes());
        }

        // Files that open and must be handled safely.
        var (hintFile, hintVault) = CreateVault(t7Seed + " hint", "pet\u202e\u0007name", WriterCheckBypass.KdfMinimum | WriterCheckBypass.HintRules, null);
        hintVault.Dispose();
        Add(
            "open-hint-with-bidi-and-control-characters",
            "A",
            "The hint holds a right-to-left override and a bell character (written with the hint rules skipped); the file opens and the displayed hint has them removed.",
            "open",
            "Opens",
            hintFile,
            new T7Observed("petname", null, null));

        var urls = new[] { "file:///etc/passwd", "ms-msdt:/id PCWDiagnostic" };
        var (urlFile, urlVault) = CreateVault(
            t7Seed + " urls",
            null,
            WriterCheckBypass.KdfMinimum,
            changes => changes.AddRecord(Record("T7 urls", "kl.login", urls.Select(static u => Text("url", u)).ToArray()), null));
        urlVault.Dispose();
        Add(
            "open-url-schemes",
            "A",
            "A record holds url values with the schemes file: and ms-msdt:; the file opens and a reader must ask before opening them.",
            "open",
            "Opens",
            urlFile,
            new T7Observed(null, urls.Select(static u => new T7UrlCheck(u, "ConfirmFirst")).ToArray(), null));

        var names = new[] { ("..\\x", "x"), ("CON", "_CON") };
        var (nameFile, nameVault) = CreateVault(
            t7Seed + " names",
            null,
            WriterCheckBypass.KdfMinimum,
            changes =>
            {
                var owner = changes.AddRecord(Record("T7 attachments", "kl.note", []), null);
                foreach (var (name, _) in names)
                {
                    changes.AddAttachment(owner, name, new MemoryStream([1, 2, 3]), null);
                }
            });
        nameVault.Dispose();
        Add(
            "open-attachment-names",
            "A",
            "A record has attachments named ..\\x and CON; the file opens and a reader must sanitize the names before using them as file names.",
            "open",
            "Opens",
            nameFile,
            new T7Observed(null, null, names.Select(static n => new T7NameCheck(n.Item1, n.Item2)).ToArray()));

        var bases = new[]
        {
            new T7Base(
                "A",
                "t7-base-a.klv",
                "A passphrase vault with a hint and one record. Its Argon2id parameters are the reader minimum, which writers must not produce and readers accept.",
                T7Passphrase,
                "blue door",
                kdfModel),
            new T7Base(
                "B",
                "t7-base-b.klv",
                "A two-epoch vault: the epoch-2 core and link have ReId set and an IdKeyCommit, and the Kind 9 object is present.",
                T7Passphrase,
                null,
                kdfModel),
            new T7Base(
                "C",
                "t7-base-c.klv",
                "A passphrase vault with an additional type-2 slot whose CertSha256 matches the Certificate in its epoch-recipients entry.",
                T7Passphrase,
                null,
                kdfModel),
        };
        var document = new T7File(
            "Negative file cases: each file differs from its base by one mutation, or is a file that must open and be handled safely. "
            + "Stage read means ReadLocked fails, unlock means UnlockWithPassphrase fails, open means both succeed.",
            bases,
            cases);
        files["t7-negative.json"] = Serialize(document, VectorJsonContext.Default.T7File);
    }

    private static (byte[] File, UnlockedVault Vault) CreateVault(string seed, string? hint, WriterCheckBypass bypass, Action<VaultChangeSet>? edit)
    {
        var context = Context(seed);
        var writer = new WriterIdentity(DeviceA, WriterName, WriterVersion, "Device A");
        using var created = new MemoryStream();
        var vault = VaultFile.CreateNew(
            new NewVaultSpec([new PassphraseSlotSpec(T7Passphrase.ToCharArray(), hint, null, ReaderMinimumKdf)]),
            writer,
            created,
            context,
            bypass);
        if (edit is null)
        {
            return (created.ToArray(), vault);
        }

        var changes = vault.BeginChanges();
        edit(changes);
        using var saved = new MemoryStream();
        vault.Save(changes, writer, saved);
        return (saved.ToArray(), vault);
    }

    private static RecordBody Record(string title, string cardType, IReadOnlyList<RecordField> fields)
        => new(title, Stamp, Stamp, null, cardType, CardCatalog.Default.CatalogVersion, fields, [], null, null, []);

    private static RecordField Text(string fieldId, string value) => new(fieldId, new TextValue(value));

    private static VaultContext Context(string seed) => new(new DeterministicRandom(seed), new FixedTimeProvider(Clock));

    private static byte[] Serialize<T>(T value, JsonTypeInfo<T> info)
        => Utf8.GetBytes(JsonSerializer.Serialize(value, info).Replace("\r\n", "\n", StringComparison.Ordinal) + "\n");

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(bytes);

    private static byte[] Fill(IRandomSource random, int length)
    {
        var bytes = new byte[length];
        random.Fill(bytes);
        return bytes;
    }

    private static byte[] EpochKey(byte[] vdk, Id16 vaultId, uint epoch)
    {
        using var pair = EpochKeyPair.Derive(vdk, vaultId, epoch);
        return pair.PublicKey;
    }

    private static byte[] Flip(byte[] file, int offset, int bit = 0)
    {
        var copy = (byte[])file.Clone();
        copy[offset] ^= (byte)(1 << bit);
        return copy;
    }

    private static byte[] FlipCopy(byte[] bytes, int bit)
    {
        bytes[0] ^= (byte)(1 << bit);
        return bytes;
    }

    private static List<TlvElement> ZeroFirstObjectId(List<TlvElement> root)
        => root.Select(static e => e.Tag != 3
            ? e
            : TlvElement.OfContainer(
                3,
                e.Children.Select(static (entry, index) => index != 0
                    ? entry.Detach()
                    : TlvElement.OfContainer(
                        1,
                        entry.Children.Select(static c => c.Tag == 1 ? TlvElement.OfId(1, TlvType.Uuid, Id16.Nil) : c.Detach()))))).ToList();

    /// <summary>Seals the manifest of a file again after <paramref name="edit"/> changed its root elements.</summary>
    private static byte[] ResealManifest(UnlockedVault vault, byte[] file, Func<List<TlvElement>, List<TlvElement>> edit)
    {
        var layout = Layout(file);
        var original = SealedObject.Parse(file.AsSpan(layout.ManifestStart, layout.ManifestLength).ToArray());
        if (!original.TryUnseal(vault.Keys, out var plaintext))
        {
            throw new InvalidOperationException("The manifest does not unseal.");
        }

        var root = TlvDecoder.Decode(plaintext, TlvSchema.Open, out _)
            .Where(static e => e.Tag != Padding.Tag)
            .Select(static e => e.Detach())
            .ToList();
        root = edit(root);
        root.Add(Padding.Create(TlvEncoder.EncodedLength(root), FormatLimits.MaxManifestPlaintextLength));
        var random = vault.Context.Random;
        var resealed = SealedObject.Seal(vault.Keys, vault.KeyBlock.KeyBlockId, Id16.Nil, Id16.Random(random), TlvEncoder.Encode(root), random);
        return [.. file.AsSpan(0, layout.ManifestStart), .. resealed.Bytes.Span, .. file.AsSpan(layout.ManifestStart + layout.ManifestLength)];
    }

    /// <summary>Puts the given objects, in that order, behind the manifest of a file.</summary>
    private static byte[] Rebuild(byte[] file, FileLayout layout, IReadOnlyList<ObjectSpan> objects)
    {
        var result = new List<byte>(file.AsSpan(0, layout.ManifestStart + layout.ManifestLength).ToArray());
        foreach (var o in objects)
        {
            result.AddRange(file.AsSpan(o.Offset, o.Length).ToArray());
        }

        return [.. result];
    }

    private static FileLayout Layout(byte[] file)
    {
        var keyBlockLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(28));
        var manifestStart = 32 + keyBlockLength;
        var manifestLength = 56 + (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(manifestStart + 52));
        var objects = new List<ObjectSpan>();
        var position = manifestStart + manifestLength;
        while (position < file.Length)
        {
            var length = 56 + (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(position + 52));
            objects.Add(new ObjectSpan(position, length, file.AsSpan(position, 16).ToArray()));
            position += length;
        }

        return new FileLayout(manifestStart, manifestLength, objects);
    }

    private static PathStep Core() => new(0x0001, 0);

    private static PathStep Lineage() => new(0x0002, 0);

    private static PathStep Slot(int index) => new(0x0004, index);

    private static PathStep Link(int index) => new(0x0001, index);

    private static PathStep Tag(ushort tag) => new(tag, 0);

    /// <summary>
    /// Finds the first value byte of an element of the key block by walking the TLV encoding (7-byte headers: tag, type,
    /// length) along the given path; an index selects among elements with the same tag.
    /// </summary>
    private static int Locate(byte[] file, params PathStep[] path)
    {
        var start = 32;
        var end = 32 + (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(28));
        foreach (var step in path)
        {
            var found = false;
            var seen = 0;
            var position = start;
            while (position + 7 <= end)
            {
                var tag = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(position));
                var length = (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(position + 3));
                if (tag == step.Tag && seen++ == step.Index)
                {
                    start = position + 7;
                    end = start + length;
                    found = true;
                    break;
                }

                position += 7 + length;
            }

            if (!found)
            {
                throw new InvalidOperationException($"The key block has no element 0x{step.Tag:x4} (index {step.Index}).");
            }
        }

        return start;
    }

    private readonly record struct PathStep(ushort Tag, int Index);

    private sealed record ObjectSpan(int Offset, int Length, byte[] Id);

    private sealed record FileLayout(int ManifestStart, int ManifestLength, IReadOnlyList<ObjectSpan> Objects);

    private sealed record ExpectedField(RecordField Field, FieldPlacement Placement, bool Masked, bool Editable, bool Searchable);

    private sealed record CardCase(string Name, string Description, string Title, string CardType, IReadOnlyList<ExpectedField> Fields);

    /// <summary>A random source that returns the given bytes, once.</summary>
    private sealed class FixedRandom : IRandomSource
    {
        private readonly byte[] _bytes;
        private int _position;

        public FixedRandom(byte[] bytes)
        {
            _bytes = bytes;
        }

        public void Fill(Span<byte> destination)
        {
            if (_position + destination.Length > _bytes.Length)
            {
                throw new InvalidOperationException("The fixed random source ran out of bytes.");
            }

            _bytes.AsSpan(_position, destination.Length).CopyTo(destination);
            _position += destination.Length;
        }
    }
}
