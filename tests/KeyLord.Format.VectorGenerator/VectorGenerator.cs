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
using KeyLord.Format.Records;
using KeyLord.Format.ReId;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Text;
using KeyLord.Format.Tlv;
using KeyLord.Format.Trust;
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
    private const string T7SecondPassphrase = "t7 second passphrase";
    private const string T8PassA = "t8 passphrase alpha";
    private const string T8PassAChanged = "t8 passphrase alpha changed";
    private const string T8PassB = "t8 passphrase bravo";
    private const string T8PassC = "t8 passphrase charlie";
    private const string T8PassD = "t8 passphrase delta";
    private const long Day = 86_400_000;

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
        AddT0(files);
        AddT1(files);
        AddT4(files);
        AddT5(files);
        AddT5a(files);
        AddT5aKeyChanges(files);
        AddT6(files);
        AddT7(files);
        AddT8(files);
        return files;
    }

    private static void AddT0(IDictionary<string, byte[]> files)
    {
        var random = new DeterministicRandom(SeedPrefix + "T0");
        var vdk = Fill(random, 32);
        var vaultId = Id16.NewUuidV4(random);
        var coreDigest = Fill(random, 32);
        var prevCoreDigest = Fill(random, 32);
        var nextVdk = Fill(random, 32);
        const uint epoch = 3;

        using var mlDsaSeed = KeyDerivation.EpochSeed(vdk, vaultId, epoch);
        using var ecSeed = KeyDerivation.EpochEcSeed(vdk, vaultId, epoch);
        var scalar = EcdsaP384.ScalarFromSeed(ecSeed.Span).ToByteArrayUnsigned();
        var scalar48 = new byte[EcdsaP384.ScalarLength];
        scalar.CopyTo(scalar48, scalar48.Length - scalar.Length);
        using var pair = EpochKeyPair.FromSeeds(mlDsaSeed.Span, ecSeed.Span);
        var evk = pair.PublicKey;
        var mlDsaPublicKey = evk.AsSpan(0, MlDsa65.PublicKeyLength).ToArray();
        var point = evk.AsSpan(MlDsa65.PublicKeyLength).ToArray();

        var nextEvk = EpochKey(nextVdk, vaultId, epoch + 1);
        var message = LinkMessage.Build(vaultId, epoch + 1, coreDigest, nextEvk, prevCoreDigest, false, []);
        var deterministic = pair.SignDeterministic(message);
        var hedged = pair.Sign(message, random);
        if (!EpochKeyPair.Verify(evk, message, deterministic) || !EpochKeyPair.Verify(evk, message, hedged)
            || deterministic.AsSpan().SequenceEqual(hedged) || !deterministic.AsSpan().SequenceEqual(pair.SignDeterministic(message)))
        {
            throw new InvalidOperationException("The epoch signatures do not behave as the vector promises.");
        }

        var ecdsaFlipped = Flip(deterministic, MlDsa65.SignatureLength);
        var mlDsaFlipped = Flip(deterministic, 0);
        if (EpochKeyPair.Verify(evk, message, ecdsaFlipped) || EpochKeyPair.Verify(evk, message, mlDsaFlipped)
            || !MlDsa65.Verify(mlDsaPublicKey, message, ecdsaFlipped.AsSpan(0, MlDsa65.SignatureLength))
            || !EcdsaP384.Verify(point, message, mlDsaFlipped.AsSpan(MlDsa65.SignatureLength)))
        {
            throw new InvalidOperationException("A half-invalid signature verifies.");
        }

        var document = new T0File(
            "Composite epoch keys: EpochSeed and EpochEcSeed of epoch 3, the P-384 scalar, the ML-DSA-65 public key, the P-384 point and the EpochVerifyKey; the lineage link of epoch 4 (its EpochVerifyKey derived from the next data key) signed with that epoch-3 key, deterministically (ML-DSA-65 deterministic variant, ECDSA RFC 6979) and hedged; and two signatures with one invalid half.",
            new T0Inputs(vaultId.ToString(), Hex(vdk), epoch),
            new T0Keys(Hex(mlDsaSeed.Span), Hex(ecSeed.Span), Hex(scalar48), Hex(mlDsaPublicKey), Hex(point), Hex(evk)),
            new T0Link(epoch + 1, Hex(coreDigest), Hex(nextVdk), Hex(nextEvk), Hex(prevCoreDigest), false, Hex(message), Hex(deterministic), Hex(hedged)),
            [
                new T0Signature("deterministic", "The deterministic signature.", Hex(deterministic), true),
                new T0Signature("hedged", "The hedged signature; its ML-DSA-65 randomness comes from the T0 stream.", Hex(hedged), true),
                new T0Signature(
                    "ecdsa_half_flipped",
                    "The deterministic signature with bit 0 of byte 3,309 (the first ECDSA byte) flipped: the ML-DSA-65 half verifies, the ECDSA half does not.",
                    Hex(ecdsaFlipped),
                    false),
                new T0Signature(
                    "ml_dsa_half_flipped",
                    "The deterministic signature with bit 0 of byte 0 flipped: the ECDSA half verifies, the ML-DSA-65 half does not.",
                    Hex(mlDsaFlipped),
                    false),
            ]);
        files["t0-epoch-keys.json"] = Serialize(document, VectorJsonContext.Default.T0File);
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
            "Passphrase slot (SlotType 1): Argon2id, S, KEK and WrappedVdk for a fixed non-ASCII passphrase, with and without a hint, the same slot copied into a forked core of the next epoch, and the vault fingerprint.",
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
            "A small vault made by two devices in three saves: 2 folders, 3 records (one with a custom field), a 2.5 MiB attachment in 3 chunks, a tombstone, a deleted-set shard, 2 device states, the epoch recipients and the manifest.",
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
            new(
                "ssh_key_group",
                "An ssh_key group on kl.ssh_key: secrecy is per part, so the private key and the passphrase are masked and never searched, while the public key and the comment are shown and searched.",
                "SSH key group",
                "kl.ssh_key",
                [
                    new ExpectedField(
                        new RecordField("ssh_key", SshGroup(1, "alice@example.com", "work laptop", "synthetic passphrase")),
                        FieldPlacement.Card,
                        true,
                        true,
                        true)
                    {
                        Parts =
                        [
                            (PartPlacement.Defined, false, true, true),
                            (PartPlacement.Defined, true, true, false),
                            (PartPlacement.Defined, true, true, false),
                            (PartPlacement.Defined, false, true, true),
                        ],
                    },
                ]),
            new(
                "group_unknown_and_wrong_kind_parts",
                "An ssh_key group with a part the format does not define (future_part) and a passphrase part stored as an Integer: both are masked and read-only, the defined parts are not.",
                "Unknown and wrong-kind parts",
                "kl.ssh_key",
                [
                    new ExpectedField(
                        new RecordField(
                            "ssh_key",
                            new GroupValue(
                            [
                                new GroupPart("comment", new TextValue("laptop")),
                                new GroupPart("future_part", new TextValue("x")),
                                new GroupPart("passphrase", new IntegerValue(7)),
                                new GroupPart("public_key", new TextValue(SshLine(2, "bob@example.com"))),
                            ])),
                        FieldPlacement.Card,
                        true,
                        true,
                        true)
                    {
                        Parts =
                        [
                            (PartPlacement.Defined, false, true, true),
                            (PartPlacement.UnknownPart, true, false, false),
                            (PartPlacement.KindMismatch, true, false, false),
                            (PartPlacement.Defined, false, true, true),
                        ],
                    },
                ]),
        };

        // Malformed groups: each makes its field unknown, and the record stays valid.
        var malformed = new (string Name, string Title, string Description, MalformedGroupReason Reason, TlvElement Group)[]
        {
            ("malformed_duplicate_part_id", "Duplicate part", "Two parts with the PartId comment.", MalformedGroupReason.DuplicatePartId, RawGroup(RawPart("comment", RawText("x")), RawPart("comment", RawText("y")))),
            ("malformed_parts_out_of_order", "Parts out of order", "The part public_key before the part comment.", MalformedGroupReason.PartsOutOfOrder, RawGroup(RawPart("public_key", RawText(SshLine(3, "c"))), RawPart("comment", RawText("x")))),
            ("malformed_nested_group", "Nested group", "A part that holds another Group.", MalformedGroupReason.NestedGroup, RawGroup(RawPart("comment", RawGroup(RawPart("comment", RawText("x")))))),
            ("malformed_17_parts", "Seventeen parts", "17 parts, p00 to p16.", MalformedGroupReason.TooManyParts, RawGroup(Enumerable.Range(0, 17).Select(static i => RawPart("p" + i.ToString("D2", CultureInfo.InvariantCulture), RawText("x"))).ToArray())),
            ("malformed_two_values", "Two values", "A part with a Text and an Integer value.", MalformedGroupReason.PartValueCount, RawGroup(RawPart("comment", RawText("x"), TlvElement.OfInt64(0x0011, 1)))),
        };
        foreach (var (name, title, description, reason, group) in malformed)
        {
            var record = DecodedRecord(title, "kl.ssh_key", [TlvElement.OfContainer(0x0022, [TlvElement.OfString(0x0001, "ssh_key"), group])]);
            var field = record.Fields.Single();
            if (field.Value is not MalformedGroupValue value || value.Reason != reason)
            {
                throw new InvalidOperationException($"Case {name} does not decode as the malformed group it lists.");
            }

            cases.Add(new CardCase(
                name,
                description + " The field is unknown: masked, read-only and preserved byte for byte; the record is valid.",
                record.Title,
                record.CardType,
                [new ExpectedField(field, FieldPlacement.OtherMalformedGroup, true, false, false)])
            {
                Decoded = record,
            });
        }

        var customRecord = DecodedRecord(
            "Group in a custom field",
            "kl.ssh_key",
            [TlvElement.OfContainer(0x0023, [TlvElement.OfString(0x0001, "Key"), TlvElement.OfBool(0x0002, false), RawGroup(RawPart("comment", RawText("x")))])]);
        if (customRecord.CustomFields.Single().Value is not MalformedGroupValue { Reason: MalformedGroupReason.InCustomField })
        {
            throw new InvalidOperationException("A group in a custom field does not decode as malformed.");
        }

        cases.Add(new CardCase(
            "malformed_group_in_custom_field",
            "A well-formed Group inside a CustomField, which never holds one: the custom field is unknown (masked, not searched), and the record is valid.",
            customRecord.Title,
            customRecord.CardType,
            [])
        {
            Decoded = customRecord,
        });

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
            ids[c.Name] = first.AddRecord(c.Decoded ?? Record(c.Title, card, c.Fields.Select(static f => f.Field).ToArray()), null);
        }

        // Records whose history and key-change logs later saves write.
        ids["key_swap"] = first.AddRecord(Record("Key swap", "kl.ssh_key", [new RecordField("ssh_key", SshGroup(40, "deploy"))]), null);
        ids["comment_only_edit"] = first.AddRecord(Record("Comment-only edit", "kl.ssh_key", [new RecordField("ssh_key", SshGroup(30, "alice"))]), null);
        ids["key_deleted_and_re_added"] = first.AddRecord(
            Record("Key deleted and re-added", "kl.server", [Text("hostname", "build.example.com"), new RecordField("ssh_key", SshGroup(20, "build"))]),
            null);
        ids["trimmed_history"] = first.AddRecord(Record("Trimmed history", "kl.ssh_key", [new RecordField("ssh_key", LargeSshGroup(100))]), null);
        using (var saved = new MemoryStream())
        {
            vault.Save(first, writer, saved);
        }

        var second = vault.BeginChanges();
        var changed = (RecordBody)vault.Find(ids["card_change"])!.Body;
        second.Update(ids["card_change"], changed with { CardType = "kl.server" });
        second.Update(ids["key_swap"], Body(ids["key_swap"]) with { Fields = [new RecordField("ssh_key", SshGroup(41, "deploy"))] });
        second.Update(ids["comment_only_edit"], Body(ids["comment_only_edit"]) with { Fields = [new RecordField("ssh_key", SshGroup(30, "bob"))] });
        second.Update(ids["key_deleted_and_re_added"], Body(ids["key_deleted_and_re_added"]) with { Fields = [Text("hostname", "build.example.com")] });
        using (var saved = new MemoryStream())
        {
            vault.Save(second, writer, saved);
        }

        var third = vault.BeginChanges();
        third.Update(
            ids["key_deleted_and_re_added"],
            Body(ids["key_deleted_and_re_added"]) with { Fields = [Text("hostname", "build.example.com"), new RecordField("ssh_key", SshGroup(21, "build"))] });
        using (var saved = new MemoryStream())
        {
            vault.Save(third, writer, saved);
        }

        // The trimmed record: every save swaps its key, and its history grows until the writer drops the oldest items.
        const int swaps = 25;
        var dropped = 0;
        byte[] last = [];
        for (var i = 1; i <= swaps; i++)
        {
            var swap = vault.BeginChanges();
            swap.Update(ids["trimmed_history"], Body(ids["trimmed_history"]) with { Fields = [new RecordField("ssh_key", LargeSshGroup(100 + i))] });
            using var saved = new MemoryStream();
            var report = vault.Save(swap, writer, saved);
            dropped += report.HistoryTrims.Where(t => t.ObjectId == ids["trimmed_history"]).Sum(static t => t.DroppedItems);
            last = saved.ToArray();
        }

        // A record with 65 key changes, one more than the format allows, as a member could write it; a reader quarantines it.
        var tooManyId = Id16.NewUuidV4(vault.Context.Random);
        var withLog = Record("Sixty-five key changes", "kl.ssh_key", [new RecordField("ssh_key", SshGroup(50, "x"))]) with
        {
            KeyChanges = Enumerable.Range(0, FormatLimits.MaxKeyChanges)
                .Select(static i => new KeyChange(Stamp, "ssh_key", "public_key", SHA256.HashData(SshBlob(1000 + i)), SHA256.HashData(SshBlob(1001 + i))))
                .ToArray(),
        };
        var bodyChildren = BodyCodec.Encode(withLog).Children.Select(static c => c.Detach()).ToList();
        var logIndex = bodyChildren.FindIndex(static c => c.Tag == 0x0029);
        bodyChildren[logIndex] = TlvElement.OfContainer(0x0029, [.. bodyChildren[logIndex].Children.Select(static c => c.Detach()), bodyChildren[logIndex].Children[0].Detach()]);
        var tooManyPlaintext = ObjectPlaintextCodec.Encode(
            new ObjectInfo(ObjectKind.Record, 1, DeviceA, Stamp, [], null, WriterVersion, null),
            TlvElement.OfContainer(0x0002, bodyChildren));
        var tooMany = SealedObject.Seal(vault.Keys, vault.KeyBlock.KeyBlockId, tooManyId, Id16.Random(vault.Context.Random), tooManyPlaintext, vault.Context.Random);
        var fileBytes = Reassemble(vault, last, objects => [.. objects, tooMany]);
        files["t5a-cards.klv"] = fileBytes;

        // Read the file back as a reader does, and check every expectation the listing states.
        var locked = VaultFile.ReadLocked(new MemoryStream(fileBytes), Context(SeedPrefix + "T5a check"));
        using var reader = locked.UnlockWithPassphrase(locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId, passphrase);
        if (reader.Quarantined.Count != 1 || reader.Quarantined[0].ObjectId != tooManyId || reader.Find(tooManyId) is not null)
        {
            throw new InvalidOperationException("The record with 65 key changes is not the only quarantined object.");
        }

        var documentCases = new List<T5aCase>();
        foreach (var c in cases)
        {
            var record = (RecordBody)reader.Find(ids[c.Name])!.Body;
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
                    || classified[i].Searchable != expected.Searchable
                    || !FieldValueComparer.Equal(classified[i].Field.Value, expected.Field.Value))
                {
                    throw new InvalidOperationException($"Card case {c.Name}, field {i}: the classifier disagrees with the listed expectation.");
                }

                var parts = classified[i].Parts.Select(static p => (p.Placement, p.Masked, p.Editable, p.Searchable)).ToArray();
                if (expected.Parts is { } expectedParts && !parts.SequenceEqual(expectedParts))
                {
                    throw new InvalidOperationException($"Card case {c.Name}, field {i}: the parts are not classified as listed.");
                }
            }

            var json = new T5aCase(c.Name, c.Description, ids[c.Name].ToString(), c.Title, c.CardType, classified.Select(FieldJson).ToArray());
            if (record.CustomFields.Count > 0)
            {
                json = json with
                {
                    CustomFields = record.CustomFields.Select(static f =>
                    {
                        var (masked, searchable) = RecordFieldClassifier.ClassifyCustom(f);
                        return new T5aCustomField(f.Caption, f.Secret, f.Value.Kind.ToString(), ValueText(f.Value), (f.Value as MalformedGroupValue)?.Reason.ToString(), masked, searchable);
                    }).ToArray(),
                };
            }

            documentCases.Add(json);
        }

        // The records with logs.
        var swapOld = SshGroup(40, "deploy");
        var swapNew = SshGroup(41, "deploy");
        documentCases.Add(LogCase(
            "key_swap",
            "A group in a HistoryItem: an ssh_key group whose key was swapped. The history holds the previous group, and KeyChanges holds one entry for each key-bearing part.",
            1,
            [
                new KeyChange(Stamp, "ssh_key", "private_key", Fp(swapOld, "private_key"), Fp(swapNew, "private_key")),
                new KeyChange(Stamp, "ssh_key", "public_key", Fp(swapOld, "public_key"), Fp(swapNew, "public_key")),
            ]));

        documentCases.Add(LogCase(
            "comment_only_edit",
            "Only the comment of the public-key line changed. The previous value is kept in the history (public_key is a key-bearing part), and no KeyChange is written, because the fingerprint of the decoded key is unchanged.",
            1,
            []));

        var deleted = SshGroup(20, "build");
        var added = SshGroup(21, "build");
        documentCases.Add(LogCase(
            "key_deleted_and_re_added",
            "An ssh_key field deleted in one save and another key added in the next: KeyChanges records each key-bearing part, first as removed (no new fingerprint), then as added (no old fingerprint). The history holds the deleted group.",
            1,
            [
                new KeyChange(Stamp, "ssh_key", "private_key", Fp(deleted, "private_key"), null),
                new KeyChange(Stamp, "ssh_key", "public_key", Fp(deleted, "public_key"), null),
                new KeyChange(Stamp, "ssh_key", "private_key", null, Fp(added, "private_key")),
                new KeyChange(Stamp, "ssh_key", "public_key", null, Fp(added, "public_key")),
            ]));

        var trimmedRecord = (RecordBody)reader.Find(ids["trimmed_history"])!.Body;
        var expectedLog = Enumerable.Range(1, swaps).SelectMany(static i =>
        {
            var before = LargeSshGroup(99 + i);
            var after = LargeSshGroup(100 + i);
            return new[]
            {
                new KeyChange(Stamp, "ssh_key", "private_key", Fp(before, "private_key"), Fp(after, "private_key")),
                new KeyChange(Stamp, "ssh_key", "public_key", Fp(before, "public_key"), Fp(after, "public_key")),
            };
        }).ToArray();
        if (dropped == 0 || trimmedRecord.History.Count + dropped != swaps)
        {
            throw new InvalidOperationException("The trimmed record did not drop history items as the vector promises.");
        }

        ExpectLog(trimmedRecord, swaps - dropped, expectedLog);
        documentCases.Add(new T5aCase(
            "trimmed_history",
            $"An ssh_key group of about 180 KiB (a synthetic key, a passphrase of 60,000 'p' and a comment of 60,000 'c') swapped in {swaps} saves. The history would take the record over 4 MiB, so the writer dropped the oldest items; KeyChanges keeps every swap, including those whose history items were dropped. The field values are not listed.",
            ids["trimmed_history"].ToString(),
            trimmedRecord.Title,
            trimmedRecord.CardType,
            [])
        {
            HistoryItemCount = trimmedRecord.History.Count,
            DroppedHistoryItems = dropped,
            KeyChanges = trimmedRecord.KeyChanges.Select(KeyChangeJson).ToArray(),
        });

        documentCases.Add(new T5aCase(
            "sixty_five_key_changes",
            "A record whose KeyChanges holds 65 entries, one more than the format allows (the last entry repeats the first). The reader quarantines the record.",
            tooManyId.ToString(),
            null,
            null,
            [])
        {
            Quarantined = true,
        });

        var document = new T5aFile(
            "Card handling: an unknown card, an unknown field, a kind mismatch, a duplicated non-repeatable field, a restriction violation and a card change; an ssh_key group, a group with an unknown and a wrong-kind part, five malformed groups and a group in a custom field; a group in a history item, a comment-only key edit, a key field deleted and re-added, a record trimmed at the object limit, and a record with 65 key changes. One record each. The key material is synthetic.",
            passphrase,
            new KdfModel(WriterKdf.MemoryKiB, WriterKdf.Iterations, WriterKdf.Parallelism),
            documentCases);
        files["t5a-cards.json"] = Serialize(document, VectorJsonContext.Default.T5aFile);

        RecordBody Body(Id16 id) => (RecordBody)vault.Find(id)!.Body with { Modified = Stamp };

        T5aCase LogCase(string name, string description, int historyItems, IReadOnlyList<KeyChange> keyChanges)
        {
            var record = (RecordBody)reader.Find(ids[name])!.Body;
            ExpectLog(record, historyItems, keyChanges);
            return new T5aCase(
                name,
                description,
                ids[name].ToString(),
                record.Title,
                record.CardType,
                RecordFieldClassifier.Classify(record, CardCatalog.Default).Select(FieldJson).ToArray())
            {
                History = record.History.Select(static h => (IReadOnlyList<T5aHistoryField>)h.Fields.Select(HistoryFieldJson).ToArray()).ToArray(),
                KeyChanges = record.KeyChanges.Select(KeyChangeJson).ToArray(),
            };
        }
    }

    private static void ExpectLog(RecordBody record, int historyItems, IReadOnlyList<KeyChange> keyChanges)
    {
        if (record.History.Count != historyItems
            || record.KeyChanges.Count != keyChanges.Count
            || record.KeyChanges.Zip(keyChanges).Any(static p => p.First.FieldId != p.Second.FieldId || p.First.PartId != p.Second.PartId
                || !SameBytes(p.First.OldFingerprint, p.Second.OldFingerprint) || !SameBytes(p.First.NewFingerprint, p.Second.NewFingerprint)))
        {
            throw new InvalidOperationException($"Record {record.Title} does not hold the history and key changes the vector promises.");
        }
    }

    private static bool SameBytes(ReadOnlyMemory<byte>? a, ReadOnlyMemory<byte>? b)
        => a is { } x ? b is { } y && x.Span.SequenceEqual(y.Span) : b is null;

    private static byte[] Fp(GroupValue group, string partId)
        => KeyFingerprint.Compute(FieldFormat.SshKey, partId, group.Parts.Single(p => p.PartId == partId).Value);

    private static T5aField FieldJson(ClassifiedField classified)
    {
        var value = classified.Field.Value;
        var json = new T5aField(
            classified.Field.FieldId,
            value.Kind.ToString(),
            ValueText(value),
            classified.Placement.ToString(),
            classified.Masked,
            classified.Editable,
            classified.Searchable);
        return value switch
        {
            GroupValue => json with
            {
                Parts = classified.Parts.Select(static p => new T5aPart(
                    p.Part.PartId,
                    p.Part.Value.Kind.ToString(),
                    ValueText(p.Part.Value),
                    p.Placement.ToString(),
                    p.Masked,
                    p.Editable,
                    p.Searchable)).ToArray(),
            },
            MalformedGroupValue malformedGroup => json with { MalformedReason = malformedGroup.Reason.ToString() },
            _ => json,
        };
    }

    private static T5aHistoryField HistoryFieldJson(RecordField field)
        => field.Value is GroupValue group
            ? new T5aHistoryField(field.FieldId, field.Value.Kind.ToString(), group.Parts.Select(static p => new T5aPartValue(p.PartId, p.Value.Kind.ToString(), ValueText(p.Value))).ToArray())
            : throw new InvalidOperationException("The vector lists only group history.");

    private static T5aKeyChange KeyChangeJson(KeyChange change)
        => new(
            change.FieldId,
            change.PartId,
            change.OldFingerprint is { } before ? Hex(before.Span) : null,
            change.NewFingerprint is { } after ? Hex(after.Span) : null);

    /// <summary>The text of a value in the listing: text as is, integers in decimal, bytes and malformed groups as hexadecimal, groups empty (their parts are listed).</summary>
    private static string ValueText(FieldValue value) => value switch
    {
        TextValue t => t.Value,
        IntegerValue n => n.Value.ToString(CultureInfo.InvariantCulture),
        BinaryValue b => Hex(b.Bytes.Span),
        GroupValue => string.Empty,
        MalformedGroupValue m => Hex(m.EncodedElement.Span),
        _ => throw new InvalidOperationException("The vector lists no other value kinds."),
    };

    /// <summary>Decodes a record body built from raw elements, as a reader decodes it from a file.</summary>
    private static RecordBody DecodedRecord(string title, string cardType, IReadOnlyList<TlvElement> elements)
    {
        var body = TlvElement.OfContainer(
            0x0002,
            [
                TlvElement.OfString(0x0003, title),
                TlvElement.OfTimestamp(0x0004, Stamp),
                TlvElement.OfTimestamp(0x0005, Stamp),
                TlvElement.OfString(0x0020, cardType),
                TlvElement.OfInt64(0x8021, CardCatalog.Default.CatalogVersion),
                .. elements,
            ]);
        var plaintext = ObjectPlaintextCodec.Encode(new ObjectInfo(ObjectKind.Record, 1, DeviceA, Stamp, [], null, WriterVersion, null), body);
        return (RecordBody)BodyCodec.Decode(ObjectKind.Record, ObjectPlaintextCodec.Decode(plaintext).Body);
    }

    private static TlvElement RawGroup(params TlvElement[] parts) => TlvElement.OfContainer(0x0015, parts);

    private static TlvElement RawPart(string partId, params TlvElement[] values) => TlvElement.OfContainer(0x0001, [TlvElement.OfString(0x0001, partId), .. values]);

    private static TlvElement RawText(string value) => TlvElement.OfString(0x0010, value);

    /// <summary>
    /// The public-key blob of synthetic key number <paramref name="n"/>: the SSH string <c>ssh-ed25519</c> and 32 bytes of
    /// SHA-256("KeyLord v4 test vector synthetic key " || n). Not a key of anyone; readers parse only the first SSH string.
    /// </summary>
    private static byte[] SshBlob(int n, int keyLength = 32)
    {
        var blob = new List<byte>();
        AppendSshString(blob, Utf8.GetBytes("ssh-ed25519"));
        AppendSshString(blob, SHA256.HashData(Utf8.GetBytes(SeedPrefix + "synthetic key " + n.ToString(CultureInfo.InvariantCulture))).AsSpan(0, keyLength).ToArray());
        return [.. blob];
    }

    private static string SshLine(int n, string comment) => "ssh-ed25519 " + Convert.ToBase64String(SshBlob(n)) + " " + comment;

    /// <summary>
    /// A synthetic encrypted OpenSSH private-key container for key number <paramref name="n"/>: the structure of an encrypted key,
    /// with an encrypted section of deterministic bytes that decrypts to nothing.
    /// </summary>
    private static string SshPrivate(int n, int encryptedLength)
    {
        var random = new DeterministicRandom(SeedPrefix + "synthetic private key " + n.ToString(CultureInfo.InvariantCulture));
        var blob = new List<byte>(Utf8.GetBytes("openssh-key-v1\0"));
        AppendSshString(blob, Utf8.GetBytes("aes256-ctr"));
        AppendSshString(blob, Utf8.GetBytes("bcrypt"));
        var kdfOptions = new List<byte>();
        AppendSshString(kdfOptions, Fill(random, 16));
        AppendU32(kdfOptions, 16);
        AppendSshString(blob, [.. kdfOptions]);
        AppendU32(blob, 1);
        AppendSshString(blob, SshBlob(n));
        AppendSshString(blob, Fill(random, encryptedLength));
        var text = Convert.ToBase64String([.. blob]);
        var builder = new StringBuilder("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for (var i = 0; i < text.Length; i += 70)
        {
            builder.Append(text, i, Math.Min(70, text.Length - i)).Append('\n');
        }

        return builder.Append("-----END OPENSSH PRIVATE KEY-----\n").ToString();
    }

    private static GroupValue SshGroup(int n, string lineComment, string? comment = null, string? passphrase = null)
    {
        var parts = new List<GroupPart>();
        if (comment is not null)
        {
            parts.Add(new GroupPart("comment", new TextValue(comment)));
        }

        if (passphrase is not null)
        {
            parts.Add(new GroupPart("passphrase", new TextValue(passphrase)));
        }

        parts.Add(new GroupPart("private_key", new TextValue(SshPrivate(n, 160))));
        parts.Add(new GroupPart("public_key", new TextValue(SshLine(n, lineComment))));
        return new GroupValue(parts);
    }

    private static GroupValue LargeSshGroup(int n) => new(
    [
        new GroupPart("comment", new TextValue(new string('c', 60_000))),
        new GroupPart("passphrase", new TextValue(new string('p', 60_000))),
        new GroupPart("private_key", new TextValue(SshPrivate(n, 44_000))),
        new GroupPart("public_key", new TextValue(SshLine(n, "large"))),
    ]);

    private static void AppendSshString(List<byte> target, byte[] value)
    {
        AppendU32(target, (uint)value.Length);
        target.AddRange(value);
    }

    private static void AppendU32(List<byte> target, uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        target.AddRange(bytes);
    }

    /// <summary>
    /// Writes a vault file again with its objects edited, and a manifest sealed again over them with the vault's keys and manifest
    /// information. Used to place objects that no writer produces.
    /// </summary>
    private static byte[] Reassemble(UnlockedVault vault, byte[] file, Func<List<SealedObject>, List<SealedObject>> edit)
    {
        var layout = Layout(file);
        var objects = edit(layout.Objects.Select(o => SealedObject.Parse(file.AsSpan(o.Offset, o.Length).ToArray())).ToList());
        objects.Sort(static (a, b) => a.ObjectId.CompareTo(b.ObjectId));
        var header = file.AsSpan(0, VaultHeader.Length);
        var keyBlock = file.AsSpan(VaultHeader.Length, layout.ManifestStart - VaultHeader.Length);
        var manifest = VaultAssembler.SealManifest(vault.Keys, vault.KeyBlock.KeyBlockId, vault.Manifest, header, keyBlock, objects, [], vault.Context.Random);
        using var stream = new MemoryStream();
        VaultAssembler.Write(stream, header, keyBlock, manifest, objects);
        return stream.ToArray();
    }

    private static void AddT5aKeyChanges(IDictionary<string, byte[]> files)
    {
        const string server = "kl.server";
        var cases = new List<T5aAuditCase>();

        void Add(string name, string description, RecordBody held, RecordBody newer, bool descends, bool changedKey, bool alert)
        {
            var verdict = KeyChangeAudit.Compare(held, newer, CardCatalog.Default, descends);
            if (verdict.ChangedKey != changedKey || verdict.Alert != alert)
            {
                throw new InvalidOperationException($"Key-change case {name}: the check gives changed {verdict.ChangedKey}, alert {verdict.Alert}.");
            }

            cases.Add(new T5aAuditCase(
                name,
                description,
                Hex(AuditPlaintext(held)),
                Hex(AuditPlaintext(newer)),
                descends,
                verdict.ChangedKey,
                verdict.Alert,
                verdict.ChangedParts.Select(static p => new T5aChangedPart(p.FieldId, p.ValueIndex, p.PartId)).ToArray()));
        }

        Add("descendant_without_key_change", "A descendant whose public key changed and whose KeyChanges has no entry for it: changed, alert.", Keys(server, [1]), Keys(server, [2]), true, true, true);
        Add("descendant_with_matching_entry", "A descendant whose key changed with the entry 1 -> 2: changed, no alert.", Keys(server, [1]), Keys(server, [2], (1, 2)), true, true, false);
        Add(
            "comment_only_edit_received",
            "Another device changed only the comment of the public-key line: the fingerprint is unchanged, so nothing is marked.",
            Keys(server, [1], comment: "alice"),
            Keys(server, [1], comment: "bob"),
            true,
            false,
            false);
        Add(
            "concurrent_key_edits",
            "Two devices changed the key concurrently (this one 1 -> 3, the winner 1 -> 2); the newer version is the conflict winner, not a descendant: changed, no alert (the losing edit lives in the conflict copy).",
            Keys(server, [3], (1, 3)),
            Keys(server, [2], (1, 2)),
            false,
            true,
            false);
        Add("two_entries_in_sequence", "Entries 1 -> 2 and 2 -> 3 replayed over {1} give {3}: no alert.", Keys(server, [1]), Keys(server, [3], (1, 2), (2, 3)), true, true, false);
        Add("broken_sequence", "Entries 1 -> 2 and 4 -> 3: there is no 4 to replace, so the replay fails: alert.", Keys(server, [1]), Keys(server, [3], (1, 2), (4, 3)), true, true, true);
        Add("two_keys_added_in_one_edit", "Two keys added in one edit, each with its own entry (absent -> 2, absent -> 3): no alert.", Keys(server, [1]), Keys(server, [1, 2, 3], (null, 2), (null, 3)), true, true, false);
        Add(
            "entry_that_cannot_apply",
            "Entries 1 -> 2, 2 -> 3 and then 1 -> 9 replayed over {1}: the last entry finds no 1, so the replay fails: alert.",
            Keys(server, [1]),
            Keys(server, [3], (1, 2), (2, 3), (1, 9)),
            true,
            true,
            true);
        Add("replay_removed_then_changed", "Held [A, B]; entries A -> absent, then B -> C; newer [C]: the replay holds.", Keys(server, [1, 2]), Keys(server, [3], (1, null), (2, 3)), true, true, false);
        Add("replay_changed_then_re_added", "Held [A]; entries A -> B, then absent -> A; newer [B, A]: the replay holds.", Keys(server, [1]), Keys(server, [2, 1], (1, 2), (null, 1)), true, true, false);
        Add("replay_no_entries", "Held [A]; no entries; newer [B]: alert.", Keys(server, [1]), Keys(server, [2]), true, true, true);
        Add(
            "field_over_max_count",
            "Five ssh_key values on kl.server (maxCount 4) and one of them changed without an entry: every field is checked, however many values it holds: changed, alert.",
            Keys(server, [1, 2, 3, 4, 5]),
            Keys(server, [1, 2, 3, 4, 6]),
            true,
            true,
            true);
        Add(
            "junk_entry",
            "Both versions hold key 1 and no pkcs12 field; the newer one appends a pkcs12.file entry that replaces a fingerprint nobody holds: the pair named by the entry is checked, the entry cannot apply: not changed, alert.",
            Keys(server, [1]),
            Keys(server, [1]) with { KeyChanges = [Filler(1)] },
            true,
            false,
            true);
        Add(
            "entry_for_part_that_is_not_key_bearing",
            "The newer version appends an entry for ssh_key.comment, which is not a key-bearing part: the entry cannot apply: not changed, alert.",
            Keys(server, [1]),
            Keys(server, [1]) with { KeyChanges = [new KeyChange(Stamp, "ssh_key", "comment", null, SHA256.HashData(SshBlob(9)))] },
            true,
            false,
            true);
        Add(
            "cap_removed_all_held_entries",
            "The held version has 10 entries; the newer one has 64 other entries, so the cap removed all held entries: the change is marked, no alert.",
            Keys(server, [1]) with { KeyChanges = Enumerable.Range(0, 10).Select(Filler).ToArray() },
            Keys(server, [2]) with { KeyChanges = Enumerable.Range(100, FormatLimits.MaxKeyChanges).Select(Filler).ToArray() },
            true,
            true,
            false);
        Add(
            "held_list_empty_newer_at_cap_after_bulk_edit",
            "The held version has no entries; one edit added 70 keys, so the writer kept only the newest 64 entries (absent -> 7 ... absent -> 70): none of the device's entries remains in a list at the cap, so continuity can't be judged: changed, no alert.",
            Keys(server, []),
            Keys(server, Enumerable.Range(1, 70).ToArray(), Enumerable.Range(7, 64).Select(static k => ((int?)null, (int?)k)).ToArray()),
            true,
            true,
            false);
        Add("reordered_ssh_keys", "Two ssh_key values swapped in order, one with a new comment: nothing is marked.", Keys(server, [1, 2]), Keys(server, [2, 1], comment: "moved"), true, false, false);
        Add(
            "undecodable_public_key",
            "A public_key line that does not decode is fingerprinted over its stored bytes; a comment part edit leaves it unchanged: nothing is marked.",
            Undecodable(server, "old", "not a key"),
            Undecodable(server, "new", "not a key"),
            true,
            false,
            false);
        Add(
            "undecodable_public_key_changed",
            "A conflict winner whose undecodable public_key bytes differ: changed, no alert.",
            Undecodable(server, "old", "not a key"),
            Undecodable(server, "old", "not a key either"),
            false,
            true,
            false);

        var line = SshLine(7, "alice@example.com");
        var encoded = line.Split(' ')[1];
        var fingerprints = new List<T5aFingerprintCase>();
        void AddFingerprint(string name, string description, string partId, string value, bool decodable)
        {
            var text = new TextValue(value);
            if (KeyMaterialFormat.IsDecodable(FieldFormat.SshKey, partId, text) != decodable)
            {
                throw new InvalidOperationException($"Fingerprint case {name}: decodability differs from the listing.");
            }

            fingerprints.Add(new T5aFingerprintCase(name, description, "ssh_key", partId, value, decodable, Hex(KeyFingerprint.Compute(FieldFormat.SshKey, partId, text))));
        }

        AddFingerprint("public_key_line", "An OpenSSH public-key line: SHA-256 of the decoded blob.", "public_key", line, true);
        AddFingerprint("public_key_other_comment", "The same key with another comment: the same fingerprint.", "public_key", SshLine(7, "bob"), true);
        AddFingerprint(
            "public_key_spaces_tabs_crlf",
            "The same key with a leading tab and space, two spaces before the comment and a trailing CR LF: the same fingerprint.",
            "public_key",
            "\t ssh-ed25519 " + encoded + "  alice@example.com\r\n",
            true);
        AddFingerprint("public_key_not_a_key", "A line that does not decode: SHA-256 of its UTF-8 bytes.", "public_key", "not a key", false);
        AddFingerprint(
            "public_key_with_options",
            "An authorized_keys line with options does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            "from=\"10.0.0.1\" " + line,
            false);
        AddFingerprint(
            "public_key_base64_length",
            "The base64 without its last character, so its length is not a multiple of 4, does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            "ssh-ed25519 " + encoded[..^1] + " alice@example.com",
            false);
        var padded = "ssh-ed25519 " + Convert.ToBase64String(SshBlob(8, 31)) + " alice@example.com";
        var paddedEncoded = padded.Split(' ')[1];
        if (!paddedEncoded.EndsWith('=') || paddedEncoded.EndsWith("==", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The padded blob does not end with one '='.");
        }

        AddFingerprint("public_key_padded", "A key whose 50-byte blob needs one '=' of padding: SHA-256 of the decoded blob.", "public_key", padded, true);
        AddFingerprint(
            "public_key_padding_removed",
            "The same line with its '=' padding removed does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            padded.Replace("=", string.Empty, StringComparison.Ordinal),
            false);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var lastSymbol = paddedEncoded[^2];
        var unusedBitSet = alphabet[alphabet.IndexOf(lastSymbol, StringComparison.Ordinal) | 1];
        if (unusedBitSet == lastSymbol)
        {
            throw new InvalidOperationException("The last symbol already has an unused bit set.");
        }

        AddFingerprint(
            "public_key_unused_bits",
            "The padded line with an unused bit of its last base64 symbol set (the symbol before '=') does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            "ssh-ed25519 " + paddedEncoded[..^2] + unusedBitSet + "= alice@example.com",
            false);
        AddFingerprint(
            "public_key_type_mismatch",
            "A line whose first token (ssh-rsa) is not the blob's first SSH string (ssh-ed25519) does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            "ssh-rsa " + encoded + " alice@example.com",
            false);
        AddFingerprint(
            "public_key_inner_cr",
            "A line with a CR inside it (not at either end) does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            "ssh-ed25519 " + encoded + " alice\rbob",
            false);
        AddFingerprint(
            "public_key_inner_lf",
            "A line with an LF inside it (not at either end) does not decode: SHA-256 of its UTF-8 bytes.",
            "public_key",
            "ssh-ed25519 " + encoded + " alice\nbob",
            false);
        AddFingerprint("private_key", "A private key (a synthetic encrypted OpenSSH container): SHA-256 of its UTF-8 bytes.", "private_key", SshPrivate(7, 160), true);
        if (fingerprints[0].Fingerprint != fingerprints[1].Fingerprint || fingerprints[0].Fingerprint != fingerprints[2].Fingerprint)
        {
            throw new InvalidOperationException("The fingerprint cases do not show what the listing promises.");
        }

        var document = new T5aKeyChangesFile(
            "The changed-key check on pairs of record versions (complete object plaintexts; KeyChanges as written, replayed over the multiset of the held version's fingerprints), and fingerprints of key-bearing parts. Key n is a synthetic key; the cards are those of the built-in catalog.",
            cases,
            fingerprints);
        files["t5a-key-changes.json"] = Serialize(document, VectorJsonContext.Default.T5aKeyChangesFile);
    }

    private static RecordBody Keys(string card, IReadOnlyList<int> keys, params (int? Old, int? New)[] changes) => Keys(card, keys, "c", changes);

    private static RecordBody Keys(string card, IReadOnlyList<int> keys, string comment, params (int? Old, int? New)[] changes)
        => Record("Keys", card, keys.Select(k => new RecordField("ssh_key", new GroupValue([new GroupPart("public_key", new TextValue(SshLine(k, comment)))]))).ToArray()) with
        {
            KeyChanges = changes.Select(static c => new KeyChange(
                Stamp,
                "ssh_key",
                "public_key",
                c.Old is { } o ? SHA256.HashData(SshBlob(o)) : (ReadOnlyMemory<byte>?)null,
                c.New is { } n ? SHA256.HashData(SshBlob(n)) : (ReadOnlyMemory<byte>?)null)).ToArray(),
        };

    private static RecordBody Undecodable(string card, string comment, string publicKey)
        => Record("Keys", card, [new RecordField("ssh_key", new GroupValue([new GroupPart("comment", new TextValue(comment)), new GroupPart("public_key", new TextValue(publicKey))]))]);

    /// <summary>An entry for another field, which the replay of ssh_key never uses.</summary>
    private static KeyChange Filler(int n) => new(
        Stamp,
        "pkcs12",
        "file",
        SHA256.HashData(Utf8.GetBytes("old " + n.ToString(CultureInfo.InvariantCulture))),
        SHA256.HashData(Utf8.GetBytes("new " + n.ToString(CultureInfo.InvariantCulture))));

    private static byte[] AuditPlaintext(RecordBody body)
        => ObjectPlaintextCodec.Encode(new ObjectInfo(ObjectKind.Record, 1, DeviceA, Stamp, [], null, WriterVersion, null), BodyCodec.Encode(body));

    private static void AddT6(IDictionary<string, byte[]> files)
    {
        var random = new DeterministicRandom(SeedPrefix + "T6");
        var idKey = Fill(random, 32);
        const uint epoch = 4;
        using var map = new ReIdMap(epoch, SecretBuffer.CopyOf(idKey));
        var now = Stamp;
        var coreCreated = new VaultTimestamp(Stamp.UnixMilliseconds - 60_000);

        // Plaintexts mapped in place.
        var plaintexts = new List<T6PlaintextCase>();
        T6PlaintextCase Mapped(string name, string description, byte[] plaintext, IReadOnlyList<Id16> objectIds, IReadOnlyList<Id16> changeIds)
        {
            var mapped = (byte[])plaintext.Clone();
            ReIdRewriter.MapInPlace(mapped, map);
            var expected = (byte[])plaintext.Clone();
            foreach (var (from, to) in objectIds.Select(i => (i, map.MapId(i))).Concat(changeIds.Select(c => (c, map.MapChange(c)))))
            {
                Replace(expected, from, to);
            }

            if (!expected.AsSpan().SequenceEqual(mapped))
            {
                throw new InvalidOperationException($"Re-ID case {name} does not map as listed.");
            }

            return new T6PlaintextCase(
                name,
                description,
                Hex(plaintext),
                Hex(mapped),
                objectIds.Select(i => new T6Mapping(i.ToString(), map.MapId(i).ToString())).ToArray(),
                changeIds.Select(c => new T6Mapping(c.ToString(), map.MapChange(c).ToString())).ToArray());
        }

        var parent = Id16.NewUuidV4(random);
        var ancestor = Id16.Random(random);
        var hiddenObject = Id16.NewUuidV4(random);
        var hiddenChange = Id16.Random(random);
        var info = new ObjectInfo(ObjectKind.Record, 3, DeviceA, Stamp, [ancestor], parent, WriterVersion, null);
        var unknown = TlvElement.OfContainer(
            0x8040,
            [TlvElement.OfId(0x0001, TlvType.ObjectRef, hiddenObject), TlvElement.OfId(0x0002, TlvType.ChangeRef, hiddenChange), TlvElement.OfString(0x0003, "future")]);
        var record = Record("Re-ID", "kl.login", [Text("username", "alice")]);
        plaintexts.Add(Mapped(
            "refs_in_unknown_element",
            "A record plaintext whose Parent and Ancestors are refs, with an unknown ignorable root element (0x8040) that holds an ObjectRef and a ChangeRef: every ref is mapped in place, the unknown ones included, and no other byte changes.",
            ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(record), [unknown]),
            [parent, hiddenObject],
            [ancestor, hiddenChange]));

        // A plaintext written non-canonically: ObjectInfo with its elements in descending tag order.
        var canonical = ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(record));
        var root = TlvDecoder.Decode(canonical, TlvSchema.Open, out _).Select(static e => e.Detach()).ToList();
        root[0] = TlvElement.OfContainer(root[0].Tag, root[0].Children.Select(static c => c.Detach()).Reverse());
        plaintexts.Add(Mapped(
            "non_canonical_order",
            "The same record written with the ObjectInfo elements in descending tag order: the refs are mapped in place and the order is kept.",
            TlvEncoder.Encode(root),
            [parent],
            [ancestor]));

        // Three old shards: shard 0x00 by device A, 0x01 by device B (two entries) and 0x02 by device A.
        var shardInputs = new[]
        {
            ShardInputOf(random, 0x00, 5, DeviceA, 1),
            ShardInputOf(random, 0x01, 9, DeviceB, 2),
            ShardInputOf(random, 0x02, 9, DeviceA, 1),
        };
        var derived = new HashSet<Id16>();
        var rebuilt = ShardRebuilder.Rebuild(shardInputs, [], now, coreCreated, map, derived);
        var shards = new T6ShardCase(
            "three_shards",
            "Three old shards (all identifiers unmapped) and the shards rebuilt from their mapped entries. Lamport = max(inputs) + 1, DeviceId nil, ChangedAt the latest input ChangedAt, Ancestors the mapped input change IDs newest first by (Lamport, DeviceId, change ID), and change_id = HMAC-SHA256(IdKey, \"KLRESH4\" || u8(s) || sorted mapped input change IDs || SHA-256(ObjectInfo element) || SHA-256(Body element))[0..16].",
            now.UnixMilliseconds,
            coreCreated.UnixMilliseconds,
            shardInputs.Select(static i => InputJson(i, true)).ToArray(),
            rebuilt.Select(static r => RebuiltJson(r, true)).ToArray());

        // A damaged shard held by two devices with different valid versions.
        var damagedChange = Id16.Random(random);
        var common = ShardInputOf(random, 0x10, 0, DeviceA, 2).Entries;
        var salvaged = new[] { common[0], EntryWithFirstByte(random, 0x10) };
        var devices = new List<T6DamagedDevice>();
        foreach (var (name, lamport) in new[] { ("device_x", 5L), ("device_y", 7L) })
        {
            var lastValid = new ShardInput(Id16.Random(random), lamport, name == "device_x" ? DeviceA : DeviceB, Stamp, common);
            var input = ShardInput.Damaged(damagedChange, lastValid, salvaged, derived);
            if (input.ChangeId != damagedChange || input.Lamport != lamport)
            {
                throw new InvalidOperationException("The damaged shard is not an input of its own.");
            }

            devices.Add(new T6DamagedDevice(
                name,
                InputJson(lastValid, true),
                InputJson(input, true),
                ShardRebuilder.Rebuild([input], [], now, coreCreated, map, derived).Select(static r => RebuiltJson(r, true)).ToArray()));
        }

        if (devices[0].Rebuilt.Select(static r => r.ChangeId).Intersect(devices[1].Rebuilt.Select(static r => r.ChangeId)).Any())
        {
            throw new InvalidOperationException("The two devices built one change ID.");
        }

        var damaged = new T6DamagedCase(
            "Shard 0x10 is damaged (quarantined) on two devices. Each holds a different last valid version (Lamport 5 and 7) with the same two entries, and salvages one of them and one more entry from the damaged version. The input stands for the damaged shard: its change ID, the last valid version's Lamport and ChangedAt, the nil DeviceId, the merged entries. The rebuilt shards differ in Lamport, so their change IDs differ: never one change ID with two plaintexts.",
            now.UnixMilliseconds,
            coreCreated.UnixMilliseconds,
            damagedChange.ToString(),
            salvaged.Select(EntryJson).ToArray(),
            devices);

        // Identical entries under two change IDs.
        var body = BodyCodec.Encode(new DeletedSetShardBody(common));
        var versions = new[]
        {
            (Change: Id16.Random(random), Lamport: 4L, Device: DeviceA),
            (Change: Id16.Random(random), Lamport: 4L, Device: DeviceB),
        };
        var kept = versions.OrderByDescending(static v => v, Comparer<(Id16 Change, long Lamport, Id16 Device)>.Create(
            static (a, b) => VersionOrder.Compare(a.Lamport, a.Device, a.Change, b.Lamport, b.Device, b.Change))).First();
        var identical = new T6ConvergeCase(
            "Two versions of a shard with identical entries under different change IDs (equal Lamport, different devices). Both devices keep the greater version by the total order (Lamport, then DeviceId, then change ID, as raw bytes); no new change is made.",
            versions.Select(v => new T6Version(v.Change.ToString(), v.Lamport, v.Device.ToString(), Hex(TlvEncoder.Encode([body])))).ToArray(),
            kept.Change.ToString());

        // All 256 shards populated.
        const int entriesPerShard = 40;
        var deletedAt = Stamp.UnixMilliseconds - 86_400_000;
        var allInputs = Enumerable.Range(0, 256).Select(s => new ShardInput(
            Id16.Random(random),
            1 + ((s * 37) % 61),
            (s % 3) switch { 0 => DeviceA, 1 => DeviceB, _ => Id16.Nil },
            new VaultTimestamp(Stamp.UnixMilliseconds - 1_000_000 + (s * 1_000)),
            RuleEntries((byte)s, entriesPerShard, deletedAt))).ToArray();
        var allRebuilt = ShardRebuilder.Rebuild(allInputs, [], now, coreCreated, map, derived);
        var again = ShardRebuilder.Rebuild(allInputs.Reverse().ToArray(), [], now, coreCreated, map, derived);
        if (allRebuilt.Count != again.Count
            || allRebuilt.Zip(again).Any(static p => p.First.ChangeId != p.Second.ChangeId || !p.First.Ancestors.SequenceEqual(p.Second.Ancestors))
            || allRebuilt.Any(static r => r.Ancestors.Count > FormatLimits.MaxAncestors)
            || !allRebuilt.Any(static r => r.Ancestors.Count == FormatLimits.MaxAncestors))
        {
            throw new InvalidOperationException("The rebuild of 256 shards is not what the vector promises.");
        }

        var allShards = new T6AllShardsCase(
            "Every one of the 256 old shards holds 40 entries, so most rebuilt shards have more than 32 inputs. Ancestors keeps the newest 32 mapped input change IDs by the total order; two copies built from the inputs in opposite orders are identical. The entries are not listed: they follow entry_rule; the rebuilt shards list the digests of their ObjectInfo and Body elements.",
            "Entry j (0 to 39) of the input for old shard s: object_id = u8(s) || SHA-256(\"KeyLord v4 test vector T6 entry\" || u8(s) || u8(j))[0..15], with the UUID version 4 bits set; final_change_id = SHA-256(\"KeyLord v4 test vector T6 change\" || u8(s) || u8(j))[0..16]; deleted_at as listed.",
            entriesPerShard,
            deletedAt,
            now.UnixMilliseconds,
            coreCreated.UnixMilliseconds,
            allInputs.Select(static i => InputJson(i, false)).ToArray(),
            allRebuilt.Select(static r => RebuiltJson(r, false)).ToArray());

        var document = new T6File(
            "Re-ID with a fixed ID key: object plaintexts mapped in place (MapId = DerivedId(\"KLREID4\" || x), MapChange = HMAC-SHA256(IdKey, \"KLRECH4\" || c)[0..16]), deleted-set shards rebuilt from three inputs, a damaged shard on two devices, identical shard entries under two change IDs, and a re-ID with all 256 shards populated. Times are milliseconds since the Unix epoch.",
            new T6Inputs(Hex(idKey), epoch),
            plaintexts,
            shards,
            damaged,
            identical,
            allShards);
        files["t6-reid.json"] = Serialize(document, VectorJsonContext.Default.T6File);
    }

    private static void Replace(byte[] bytes, Id16 from, Id16 to)
    {
        Span<byte> pattern = stackalloc byte[16];
        Span<byte> replacement = stackalloc byte[16];
        from.WriteTo(pattern);
        to.WriteTo(replacement);
        var found = false;
        for (var i = 0; i + 16 <= bytes.Length; i++)
        {
            if (bytes.AsSpan(i, 16).SequenceEqual(pattern))
            {
                replacement.CopyTo(bytes.AsSpan(i));
                found = true;
            }
        }

        if (!found)
        {
            throw new InvalidOperationException("The identifier is not in the plaintext.");
        }
    }

    private static ShardInput ShardInputOf(IRandomSource random, byte shard, long lamport, Id16 device, int entries)
        => new(
            Id16.Random(random),
            lamport,
            device,
            new VaultTimestamp(Stamp.UnixMilliseconds - (lamport * 1_000)),
            Enumerable.Range(0, entries).Select(_ => EntryWithFirstByte(random, shard)).OrderBy(static e => e.ObjectId).ToArray());

    private static DeletedEntry EntryWithFirstByte(IRandomSource random, byte first)
    {
        Span<byte> id = stackalloc byte[16];
        Id16.NewUuidV4(random).WriteTo(id);
        id[0] = first;
        return new DeletedEntry(Id16.FromBytes(id), Id16.Random(random), new VaultTimestamp(Stamp.UnixMilliseconds - 3_600_000));
    }

    private static DeletedEntry[] RuleEntries(byte shard, int count, long deletedAt)
        => Enumerable.Range(0, count).Select(j =>
        {
            var objectId = new byte[16];
            objectId[0] = shard;
            SHA256.HashData(Utf8.GetBytes(SeedPrefix + "T6 entry").Concat(new[] { shard, (byte)j }).ToArray()).AsSpan(0, 15).CopyTo(objectId.AsSpan(1));
            objectId[6] = (byte)((objectId[6] & 0x0F) | 0x40);
            objectId[8] = (byte)((objectId[8] & 0x3F) | 0x80);
            var change = SHA256.HashData(Utf8.GetBytes(SeedPrefix + "T6 change").Concat(new[] { shard, (byte)j }).ToArray()).AsSpan(0, 16);
            return new DeletedEntry(Id16.FromBytes(objectId), Id16.FromBytes(change), new VaultTimestamp(deletedAt));
        }).OrderBy(static e => e.ObjectId).ToArray();

    private static T6Entry EntryJson(DeletedEntry entry) => new(entry.ObjectId.ToString(), entry.FinalChangeId.ToString(), entry.DeletedAt.UnixMilliseconds);

    private static T6ShardInput InputJson(ShardInput input, bool withEntries)
        => new(
            input.ChangeId.ToString(),
            input.Lamport,
            input.DeviceId.ToString(),
            input.ChangedAt?.UnixMilliseconds,
            withEntries ? input.Entries.Select(EntryJson).ToArray() : null);

    private static T6RebuiltShard RebuiltJson(RebuiltShard shard, bool withEncodings)
    {
        var info = TlvEncoder.Encode([ObjectPlaintextCodec.InfoElement(shard.Info)]);
        var body = TlvEncoder.Encode([BodyCodec.Encode(shard.Body)]);
        return new T6RebuiltShard(
            shard.Shard,
            shard.ChangeId.ToString(),
            shard.Lamport,
            shard.ChangedAt.UnixMilliseconds,
            shard.Ancestors.Select(static a => a.ToString()).ToArray(),
            shard.Body.Entries.Count,
            withEncodings ? shard.Body.Entries.Select(EntryJson).ToArray() : null,
            withEncodings ? Hex(info) : null,
            withEncodings ? Hex(body) : null,
            Hex(SHA256.HashData(info)),
            Hex(SHA256.HashData(body)));
    }

    private static void AddT8(IDictionary<string, byte[]> files)
    {
        var seed = SeedPrefix + "T8";
        var writer = new WriterIdentity(DeviceA, WriterName, WriterVersion, "Device A");
        var blocks = new Dictionary<string, (byte[] Bytes, IReadOnlyList<RecipientInfo> Recipients)>(StringComparer.Ordinal);
        Id16 a, b, c;
        UnlockedVault vault;
        using (var created = new MemoryStream())
        {
#pragma warning disable CA2000 // Each protection change disposes the vault it replaces; the finally below disposes the last one.
            vault = VaultFile.CreateNew(
#pragma warning restore CA2000
                new NewVaultSpec([T8Spec(T8PassA, "A"), T8Spec(T8PassB, "B")]),
                writer,
                created,
                Context(seed + " e1"),
                WriterCheckBypass.None);
            blocks["e1"] = (created.ToArray(), vault.Recipients.ToArray());
        }

        try
        {
            a = vault.Recipients.Single(static r => r.DisplayLabel == "A").SlotId;
            b = vault.Recipients.Single(static r => r.DisplayLabel == "B").SlotId;
            ProtectionChangeReport Step(string name, ProtectionChange change)
            {
                using var destination = new MemoryStream();
                var result = vault.ChangeProtection(change, writer, destination);
                vault = result.Vault;
                blocks[name] = (destination.ToArray(), vault.Recipients.ToArray());
                return result.Report;
            }

            c = Step("e2", new ProtectionChange { Keep = [T8Kept(a, T8PassA), T8Kept(b, T8PassB)], Add = [T8Spec(T8PassC, "C", "the usual one")] }).AddedSlots.Single();
            if (!Step("e3", new ProtectionChange { Keep = [T8Kept(a, T8PassA), T8Kept(c, T8PassC)] }).ReId)
            {
                throw new InvalidOperationException("The T8 removal at e3 did not re-ID the vault.");
            }

            Step("e4", new ProtectionChange { Keep = [T8Kept(a, T8PassA) with { NewPassphrase = T8PassAChanged.ToCharArray() }, T8Kept(c, T8PassC)] });
            var raised = KdfParameters.WriterMinimum with { Iterations = KdfParameters.WriterMinimum.Iterations + 1 };
            Step("e5", new ProtectionChange { Keep = [T8Kept(a, T8PassAChanged), T8Kept(c, T8PassC) with { NewKdf = raised }] });
            for (var epoch = 6; epoch <= 9; epoch++)
            {
                var label = epoch.ToString(CultureInfo.InvariantCulture);
                Step(
                    "e" + label,
                    new ProtectionChange { Keep = [T8Kept(a, T8PassAChanged) with { Label = "A e" + label }, T8Kept(c, T8PassC) with { Label = "C e" + label }] });
            }
        }
        finally
        {
            vault.Dispose();
        }

        byte[] Fork(string name, Id16 slot, string passphrase, ProtectionChange change)
        {
            var locked = VaultFile.ReadLocked(new MemoryStream(blocks["e2"].Bytes), Context(seed + " " + name));
            using var source = locked.UnlockWithPassphrase(slot, passphrase);
            using var destination = new MemoryStream();
            using (source.ChangeProtection(change, writer, destination).Vault)
            {
                return destination.ToArray();
            }
        }

        // Three branches made from e2: e3' adds D; e3'' is made by the holder of B, who knows only B's passphrase, so A and C
        // are removed; e3''' removes C.
        var forks = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            ["e3'"] = Fork("e3'", a, T8PassA, new ProtectionChange { Keep = [T8Kept(a, T8PassA), T8Kept(b, T8PassB), T8Kept(c, T8PassC)], Add = [T8Spec(T8PassD, "D")] }),
            ["e3''"] = Fork("e3''", b, T8PassB, new ProtectionChange { Keep = [T8Kept(b, T8PassB)] }),
            ["e3'''"] = Fork("e3'''", a, T8PassA, new ProtectionChange { Keep = [T8Kept(a, T8PassA), T8Kept(b, T8PassB)] }),
        };

        byte[] other;
        using (var created = new MemoryStream())
        {
            using var unrelated = VaultFile.CreateNew(new NewVaultSpec([T8Spec(T8PassA, "A")]), writer, created, Context(seed + " unrelated"), WriterCheckBypass.None);
            other = created.ToArray();
        }

        var keyBlocks = blocks.ToDictionary(static p => p.Key, static p => KeyBlockOf(p.Value.Bytes), StringComparer.Ordinal);
        foreach (var (name, bytes) in forks)
        {
            keyBlocks[name] = KeyBlockOf(bytes);
        }

        var summaries = keyBlocks.ToDictionary(static p => p.Key, static p => Summary8(p.Value), StringComparer.Ordinal);
        var otherSummary = Summary8(KeyBlockOf(other));
        var links = new Dictionary<LinkIdentity, LineageLink>();
        foreach (var link in summaries.Values.Append(otherSummary).SelectMany(static k => k.Links))
        {
            links.TryAdd(link.Identity, link);
        }

        var d = summaries["e3'"].Slots.Single(s => s.SlotId != a && s.SlotId != b && s.SlotId != c).SlotId;
        var fingerprint = summaries["e1"].ComputeFingerprint().Bytes.ToArray();
        var now = Stamp;
        TrustEntry Pin(string name) => TrustPolicy.Accept(null, summaries[name], blocks[name].Recipients, fingerprint, DeviceA, now, confirmedCurrent: true);

        // Synthetic epoch logs: the rate rule counts entries, not epoch numbers. The first total - recent entries are outside the
        // window (40 days ago, then exactly 30 days ago); the others are 1, 2, ... days ago.
        EpochAcceptance[] Log(int recent, int total)
            => Enumerable.Range(1, total).Select(i => new EpochAcceptance(
                (uint)i,
                new VaultTimestamp(i <= total - recent ? now.UnixMilliseconds - ((i == 1 ? 40 : 30) * Day) : now.UnixMilliseconds - ((total - i + 1) * Day)))).ToArray();

        var ids = new Dictionary<char, Id16> { ['A'] = a, ['B'] = b, ['C'] = c, ['D'] = d };
        var cases = new List<T8Case>();
        void Add(
            string name,
            string description,
            TrustEntry? pinned,
            string file,
            long? ownCounter,
            TrustCase expectedCase,
            BlockingReason[] blocking,
            string added = "",
            string removed = "",
            T8ChangedSlot[]? changed = null)
        {
            var expected = new T8Expected(
                expectedCase.ToString(),
                blocking.Select(static r => r.ToString()).ToArray(),
                added.Select(x => IdHex(ids[x])).ToArray(),
                removed.Select(x => IdHex(ids[x])).ToArray(),
                changed ?? [],
                expectedCase == TrustCase.Extended ? summaries[file].Epoch - pinned!.Head.Epoch : 0,
                expectedCase == TrustCase.Known);
            var json = new T8Case(name, description, pinned is null ? null : PinnedJson(pinned, links), Hex(keyBlocks[file]), now.UnixMilliseconds, ownCounter, expected);

            // The listing is checked against the policy, with the entry rebuilt from its JSON form.
            var verdict = TrustPolicy.Classify(json.Pinned is null ? null : EntryFromJson(json.Pinned), Summary8(Convert.FromHexString(json.KeyBlock)), now, ownCounter);
            if (verdict.Case.ToString() != expected.Case
                || !verdict.Blocking.Select(static r => r.ToString()).SequenceEqual(expected.Blocking)
                || !verdict.AddedSlots.Select(static s => IdHex(s.SlotId)).SequenceEqual(expected.Added)
                || !verdict.RemovedSlots.Select(static s => IdHex(s.SlotId)).SequenceEqual(expected.Removed)
                || !verdict.ChangedSlots.Select(static s => new T8ChangedSlot(IdHex(s.SlotId), s.SaltChanged, s.ParametersChanged, s.HintChanged)).SequenceEqual(expected.Changed)
                || verdict.EpochsSpanned != expected.EpochsSpanned
                || verdict.AllowsAutomaticUnlock != expected.AllowsAutomaticUnlock)
            {
                throw new InvalidOperationException($"T8 case {name} does not give the listed verdict.");
            }

            cases.Add(json);
        }

        T8ChangedSlot Changed(char slot, bool salt, bool parameters, bool hint) => new(IdHex(ids[slot]), salt, parameters, hint);
        BlockingReason[] none = [];
        var stalePin = Pin("e5") with { DeviceStates = new Dictionary<Id16, long> { [DeviceA] = 3 } };

        Add("known", "The pinned head is the file's head.", Pin("e2"), "e2", null, TrustCase.Known, none);
        Add("unknown", "No entry for the vault: trust on first use.", null, "e1", null, TrustCase.Unknown, none);
        Add("extended_removal", "One epoch that removes B: accepted with a notice.", Pin("e2"), "e3", null, TrustCase.Extended, none, removed: "B");
        Add("extended_added", "One epoch that adds C.", Pin("e1"), "e2", null, TrustCase.Extended, [BlockingReason.AddedIdentity], added: "C");
        Add(
            "extended_re_added",
            "One epoch that adds C, which the entry lists as revoked.",
            Pin("e1") with { Revoked = [new RevokedIdentity(c, SlotTypes.Passphrase, 1)] },
            "e2",
            null,
            TrustCase.Extended,
            [BlockingReason.AddedIdentity, BlockingReason.ReAddedIdentity],
            added: "C");
        Add("jump_4_epochs", "Four label-only epochs at once.", Pin("e5"), "e9", null, TrustCase.Extended, [BlockingReason.TooManyEpochsAtOnce]);
        Add("jump_3_epochs", "Three label-only epochs at once.", Pin("e5"), "e8", null, TrustCase.Extended, none);
        Add(
            "eleven_in_30_days",
            "Three epochs at once; the (synthetic) epoch log holds 8 acceptances in the last 30 days and 2 older ones, so 8 + 3 = 11.",
            Pin("e5") with { EpochLog = Log(8, 10) },
            "e8",
            null,
            TrustCase.Extended,
            [BlockingReason.TooManyEpochsIn30Days]);
        Add(
            "ten_in_30_days",
            "Three epochs at once; the (synthetic) epoch log holds 7 acceptances in the last 30 days and 2 older ones, so 7 + 3 = 10.",
            Pin("e5") with { EpochLog = Log(7, 9) },
            "e8",
            null,
            TrustCase.Extended,
            none);
        Add(
            "not_current_31_days",
            "One epoch; the head was last confirmed current 31 days ago.",
            Pin("e5") with { LastCurrent = new VaultTimestamp(now.UnixMilliseconds - (31 * Day)) },
            "e6",
            null,
            TrustCase.Extended,
            [BlockingReason.NotCurrentFor30Days]);
        Add(
            "changed_passphrase_on_last_slot",
            "A's passphrase changed (a new salt); this device unlocks with A.",
            Pin("e3") with { UnlockedSlots = [a], LastSlot = a },
            "e4",
            null,
            TrustCase.Extended,
            [BlockingReason.ChangedOwnSlot],
            changed: [Changed('A', true, false, false)]);
        Add(
            "changed_passphrase_other_slot",
            "A's passphrase changed; this device unlocks with C, so the change is listed but does not block.",
            Pin("e3") with { UnlockedSlots = [c], LastSlot = c },
            "e4",
            null,
            TrustCase.Extended,
            none,
            changed: [Changed('A', true, false, false)]);
        Add(
            "raised_parameters_on_last_slot",
            "C's Argon2id iterations raised by one (with a new salt, the hint kept); this device unlocks with C.",
            Pin("e4") with { UnlockedSlots = [c], LastSlot = c },
            "e5",
            null,
            TrustCase.Extended,
            [BlockingReason.ChangedOwnSlot],
            changed: [Changed('C', true, true, false)]);
        Add("stale_trust_store", "One epoch; the file holds this device's counter 4, the entry records 3.", stalePin, "e6", 4, TrustCase.Extended, [BlockingReason.StaleTrustStore]);
        Add("stale_known", "The same stale entry against its own head: staleness never blocks Known.", stalePin, "e5", 4, TrustCase.Known, none);
        Add("fork", "A branch of epoch 3, made from e2, that adds D.", Pin("e3"), "e3'", null, TrustCase.ForkOrRollback, none);
        Add("removed_signer_re_keying", "A branch of epoch 3 made from e2 by the holder of B, who keeps only B.", Pin("e3"), "e3''", null, TrustCase.ForkOrRollback, none);
        Add("rollback", "The file is the older epoch 2.", Pin("e3"), "e2", null, TrustCase.ForkOrRollback, none);
        Add(
            "genesis_mismatch_equal_head",
            "The entry's genesis is replaced by another vault's genesis link; its head equals the file's.",
            Pin("e3") with { Genesis = otherSummary.Genesis.Identity },
            "e3",
            null,
            TrustCase.ForkOrRollback,
            none);

        var forkCases = new List<T8ForkCase>();
        void AddFork(string name, string description, string first, string second, int? expected)
        {
            if (TrustPolicy.ChooseForkDefault(summaries[first], summaries[second]) != expected)
            {
                throw new InvalidOperationException($"T8 fork case {name} does not give the listed default.");
            }

            forkCases.Add(new T8ForkCase(name, description, Hex(keyBlocks[first]), Hex(keyBlocks[second]), expected));
        }

        AddFork("removal_branch_default", "e3 {A, C} against e3' {A, B, C, D}: e3 is a strict subset.", "e3", "e3'", 0);
        AddFork("neither_subset", "e3 {A, C} against e3''' {A, B}, both made from e2: neither is a subset of the other.", "e3", "e3'''", null);
        AddFork("salt_change_is_new_identity", "e3 {A, C} against e4 {A', C}: A with a new salt is another identity.", "e3", "e4", null);

        var document = new T8File(
            "Trust store and trust policy (spec 9.3): pre-unlock decisions of a key block against a pinned entry, and fork defaults. The lineage holds passphrase slots only.",
            cases,
            forkCases);
        files["t8-trust.json"] = Serialize(document, VectorJsonContext.Default.T8File);
    }

    private static PassphraseSlotSpec T8Spec(string passphrase, string label, string? hint = null) => new(passphrase.ToCharArray(), hint, label, KdfParameters.WriterMinimum);

    private static KeptPassphraseSlot T8Kept(Id16 slotId, string passphrase) => new(slotId, passphrase.ToCharArray());

    private static byte[] KeyBlockOf(byte[] file)
    {
        var header = VaultHeader.Parse(file.AsSpan(0, VaultHeader.Length));
        return file.AsSpan(0, VaultHeader.Length + (int)header.KeyBlockLength).ToArray();
    }

    private static KeyBlockSummary Summary8(byte[] bytes) => VaultFile.ReadLocked(new MemoryStream(bytes)).KeyBlock;

    private static string IdHex(Id16 id)
    {
        var bytes = new byte[16];
        id.WriteTo(bytes);
        return Hex(bytes);
    }

    private static string? HexOrNull(ReadOnlyMemory<byte>? bytes) => bytes is { } b ? Hex(b.Span) : null;

    private static T8Link LinkJson(LinkIdentity identity, IReadOnlyDictionary<LinkIdentity, LineageLink> links)
    {
        var link = links[identity];
        return new T8Link(link.Epoch, Hex(link.CoreDigest), Hex(link.EpochVerifyKey), Hex(link.PrevCoreDigest), link.ReId, link.ReId ? Hex(link.IdKeyCommit!) : null);
    }

    private static T8Pinned PinnedJson(TrustEntry e, IReadOnlyDictionary<LinkIdentity, LineageLink> links)
        => new(
            IdHex(e.VaultId),
            Hex(e.Fingerprint.Span),
            LinkJson(e.Genesis, links),
            LinkJson(e.Head, links),
            IdHex(e.HeadKeyBlockId),
            Hex(e.LineageDigest.Span),
            e.PinnedAt.UnixMilliseconds,
            e.LastCurrent.UnixMilliseconds,
            e.EpochLog.Select(static l => new T8EpochAcceptance(l.Epoch, l.AcceptedAt.UnixMilliseconds)).ToArray(),
            e.Slots.Select(static s => new T8PinnedSlot(
                IdHex(s.SlotId),
                s.SlotType,
                HexOrNull(s.SlotContext),
                s.Kdf is { } k ? new KdfModel(k.MemoryKiB, k.Iterations, k.Parallelism) : null,
                HexOrNull(s.KdfSalt),
                s.Hint,
                s.Label)).ToArray(),
            e.Revoked.Select(static r => new T8Revoked(IdHex(r.SlotId), r.SlotType, r.Epoch)).ToArray(),
            new SortedDictionary<string, long>(e.DeviceStates.ToDictionary(static p => IdHex(p.Key), static p => p.Value), StringComparer.Ordinal),
            IdHex(e.DeviceId),
            e.UnlockedSlots.Select(IdHex).ToArray(),
            e.LastSlot is { } last ? IdHex(last) : null,
            e.MaxRevision);

    private static TrustEntry EntryFromJson(T8Pinned p)
    {
        static Id16 Id(string hex) => Id16.FromBytes(Convert.FromHexString(hex));
        static byte[]? Bytes(string? hex) => hex is null ? null : Convert.FromHexString(hex);
        static LinkIdentity Link(T8Link l) => new((uint)l.Epoch, Bytes(l.CoreDigest)!, Bytes(l.EpochVerifyKey)!, Bytes(l.PrevCoreDigest)!, l.ReId, Bytes(l.IdKeyCommit));
        return new TrustEntry(
            Id(p.VaultId),
            Bytes(p.Fingerprint),
            Link(p.Genesis),
            Link(p.Head),
            Id(p.HeadKeyBlockId),
            Bytes(p.LineageDigest),
            new VaultTimestamp(p.PinnedAt),
            new VaultTimestamp(p.LastCurrent),
            p.EpochLog.Select(static l => new EpochAcceptance((uint)l.Epoch, new VaultTimestamp(l.AcceptedAt))).ToArray(),
            p.Slots.Select(static s => new PinnedSlot(
                Id(s.SlotId),
                s.SlotType,
                Bytes(s.SlotContext),
                s.Kdf is { } k ? new KdfParameters(k.MemoryKib, k.Iterations, k.Parallelism) : null,
                Bytes(s.KdfSalt),
                s.Hint,
                s.Label)).ToArray(),
            p.Revoked.Select(static r => new RevokedIdentity(Id(r.SlotId), r.SlotType, (uint)r.Epoch)).ToArray(),
            p.DeviceStates.ToDictionary(static x => Id(x.Key), static x => x.Value),
            Id(p.DeviceId),
            p.UnlockedSlots.Select(Id).ToArray(),
            p.LastSlot is null ? null : Id(p.LastSlot),
            p.MaxRevision);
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

            // Composite keys: the second half of a composite value.
            Add(
                "link-signature-ecdsa-half",
                "A",
                "Flip bit 0 of byte 3,309 of the link LinkSignature, the first byte of its ECDSA half; no other byte changes, so the ML-DSA-65 half still verifies.",
                "read",
                "Tampered",
                FlipLinkSignatureByte(baseA, vaultA, MlDsa65.SignatureLength));
            Add(
                "core-epoch-verify-key-p384-half",
                "A",
                "Flip bit 0 of byte 1,952 of the core EpochVerifyKey, the first byte (0x04) of its P-384 point.",
                "read",
                "Tampered",
                Flip(baseA, Locate(baseA, Core(), Tag(3)) + MlDsa65.PublicKeyLength));
            Add(
                "manifest-entries-swapped",
                "A",
                "The manifest is sealed again with its first two Objects entries swapped.",
                "unlock",
                "Corrupt",
                ResealManifest(vaultA, baseA, static root => root.Select(static e => e.Tag == 3 ? TlvElement.OfContainer(3, SwapFirstTwo(e.Children, 1)) : e).ToList()));

            // A tombstone whose PreviousKind is 5 (a deleted-set shard), which no tombstone may name.
            var tombstoneId = Id16.NewUuidV4(random);
            var tombstoneBody = BodyCodec.Encode(new TombstoneBody(Stamp, ObjectKind.Record));
            var tombstone = SealedObject.Seal(
                vaultA.Keys,
                vaultA.KeyBlock.KeyBlockId,
                tombstoneId,
                Id16.Random(random),
                ObjectPlaintextCodec.Encode(
                    new ObjectInfo(ObjectKind.Tombstone, 1, DeviceA, Stamp, [], null, WriterVersion, null),
                    TlvElement.OfContainer(0x0002, tombstoneBody.Children.Select(static c => c.Tag == 0x0002 ? TlvElement.OfInt64(0x0002, 5) : c.Detach()))),
                random);
            Add(
                "open-tombstone-previous-kind-5",
                "A",
                "A tombstone with PreviousKind 5 is added (and the manifest sealed again): the file opens and that object is quarantined.",
                "open",
                "Opens",
                Reassemble(vaultA, baseA, objects => [.. objects, tombstone]),
                new T7Observed(null, null, null) { Quarantined = [tombstoneId.ToString()] });

            // A deleted-set shard whose two entries are out of order.
            var shardId = DerivedIds.DeletedShard(vaultA.Keys, 0x00);
            var shardEntries = new[] { EntryWithFirstByte(random, 0x00), EntryWithFirstByte(random, 0x00) }.OrderBy(static e => e.ObjectId).ToArray();
            var shardBody = BodyCodec.Encode(new DeletedSetShardBody(shardEntries));
            var shard = SealedObject.Seal(
                vaultA.Keys,
                vaultA.KeyBlock.KeyBlockId,
                shardId,
                Id16.Random(random),
                ObjectPlaintextCodec.Encode(
                    new ObjectInfo(ObjectKind.DeletedSetShard, 1, DeviceA, Stamp, [], null, WriterVersion, null),
                    TlvElement.OfContainer(0x0002, SwapFirstTwo(shardBody.Children, 1))),
                random);
            Add(
                "open-shard-entries-swapped",
                "A",
                "Deleted-set shard 0 with two entries is added, sealed with its entries swapped (and the manifest sealed again): the file opens and the shard is quarantined.",
                "open",
                "Opens",
                Reassemble(vaultA, baseA, objects => [.. objects, shard]),
                new T7Observed(null, null, null) { Quarantined = [shardId.ToString()] });

            // An ignorable element at the key-block root whose complete encoding is 65,537 bytes, one more than the limit.
            var padding = TlvEncoder.Encode([TlvElement.OfBytes(0x8010, new byte[65_537 - 7])]);
            var keyBlockEnd = 32 + (int)BinaryPrimitives.ReadUInt32LittleEndian(baseA.AsSpan(28));
            byte[] padded = [.. baseA.AsSpan(0, keyBlockEnd), .. padding, .. baseA.AsSpan(keyBlockEnd)];
            BinaryPrimitives.WriteUInt32LittleEndian(padded.AsSpan(28), (uint)(keyBlockEnd - 32 + padding.Length));
            Add(
                "keyblock-unknown-65537-bytes",
                "A",
                "An ignorable element 0x8010 (Bytes) whose complete encoding is 65,537 bytes is appended to the key-block root, and keyblock_length adjusted: over the 64 KiB limit of unknown key-block data.",
                "read",
                "Corrupt",
                padded);
        }

        // Base B: created at epoch 1 with two passphrase slots, then one ChangeProtection that removes the second slot, so epoch 2
        // re-IDs the vault: the epoch-2 core and link have ReId set and an IdKeyCommit, and the Kind 9 object holds the epoch-2 ID key.
        byte[] baseB;
        var writerB = new WriterIdentity(DeviceA, WriterName, WriterVersion, "Device A");
        using (var created = new MemoryStream())
        {
            using var epoch1 = VaultFile.CreateNew(
                new NewVaultSpec(
                [
                    new PassphraseSlotSpec(T7Passphrase.ToCharArray(), null, "kept", ReaderMinimumKdf),
                    new PassphraseSlotSpec(T7SecondPassphrase.ToCharArray(), null, "removed", ReaderMinimumKdf),
                ]),
                writerB,
                created,
                Context(t7Seed + " base B"),
                WriterCheckBypass.KdfMinimum);
            var changes = epoch1.BeginChanges();
            changes.AddRecord(Record("T7 record", "kl.login", [Text("username", "alice")]), null);
            using (var saved = new MemoryStream())
            {
                epoch1.Save(changes, writerB, saved);
            }

            var keptSlot = epoch1.Recipients.Single(static r => r.DisplayLabel == "kept").SlotId;
            using var changed = new MemoryStream();
            var result = epoch1.ChangeProtection(
                new ProtectionChange { Keep = [new KeptPassphraseSlot(keptSlot, T7Passphrase.ToCharArray()) { NewKdf = KdfParameters.WriterMinimum }] },
                writerB,
                changed);
            using (result.Vault)
            {
                var history = result.Vault.Objects.Select(static o => o.Body).OfType<ReIdKeyHistoryBody>().Single();
                if (result.Report.Epoch != 2 || !result.Report.ReId || result.Report.RemovedSlots.Count != 1 || history.Entries.Single().Epoch != 2
                    || result.Vault.KeyBlock.Core.Slots.Count != 1)
                {
                    throw new InvalidOperationException("Base B is not the change the vector promises.");
                }
            }

            baseB = changed.ToArray();
        }

        files["t7-base-b.klv"] = baseB;
        Add("core-reid-cleared", "B", "Epoch-2 core: ReId 1 becomes 0 while IdKeyCommit is still present.", "read", "Corrupt", Flip(baseB, Locate(baseB, Core(), Tag(5))));
        Add("core-id-key-commit", "B", "Flip bit 0 of the epoch-2 core IdKeyCommit.", "read", "Tampered", Flip(baseB, Locate(baseB, Core(), Tag(6))));
        Add("link-reid-cleared", "B", "Epoch-2 link: ReId 1 becomes 0 while IdKeyCommit is still present.", "read", "Corrupt", Flip(baseB, Locate(baseB, Lineage(), Link(1), Tag(6))));
        Add("link-id-key-commit", "B", "Flip bit 0 of the epoch-2 link IdKeyCommit.", "read", "Tampered", Flip(baseB, Locate(baseB, Lineage(), Link(1), Tag(7))));
        Add("links-swapped", "B", "The two links of the lineage are swapped.", "read", "Tampered", SwapKeyBlockElements(baseB, Lineage(), 0x0001));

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
            var baseC = tvC.ToBytes();
            files["t7-base-c.klv"] = baseC;
            Add("core-slots-swapped", "C", "The two slots of the core are swapped.", "read", "Corrupt", SwapKeyBlockElements(baseC, Core(), 0x0004));

            var recipients = tvC.Get(tvC.RecipientsId);
            if (!recipients.TryUnseal(tvC.Keys, out var recipientsPlaintext))
            {
                throw new InvalidOperationException("The epoch recipients do not unseal.");
            }

            var decoded = ObjectPlaintextCodec.Decode(recipientsPlaintext);
            tvC.Put(tvC.SealPlaintext(
                tvC.RecipientsId,
                ObjectPlaintextCodec.Encode(decoded.Info, TlvElement.OfContainer(0x0002, SwapFirstTwo(decoded.Body.Children, 0x0002)), decoded.UnknownRootElements),
                recipients.ChangeId));
            Add(
                "recipients-swapped",
                "C",
                "The epoch-recipients object (Kind 8) is sealed again with its two Recipient entries swapped, and the manifest sealed again.",
                "unlock",
                "Corrupt",
                tvC.ToBytes());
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
                "A two-epoch vault made by a real ChangeProtection: created at epoch 1 with two passphrase slots and one record, then the second slot removed and the kept slot raised to the writer-minimum Argon2id parameters. The removal re-IDs the vault: the epoch-2 core and link have ReId set and an IdKeyCommit, and the re-ID key history (Kind 9) holds the epoch-2 ID key.",
                T7Passphrase,
                null,
                new KdfModel(KdfParameters.WriterMinimum.MemoryKiB, KdfParameters.WriterMinimum.Iterations, KdfParameters.WriterMinimum.Parallelism)),
            new T7Base(
                "C",
                "t7-base-c.klv",
                "A passphrase vault with an additional type-2 slot whose CertSha256 matches the Certificate in its epoch-recipients entry.",
                T7Passphrase,
                null,
                kdfModel),
        };
        var document = new T7File(
            "Negative file cases: each file differs from its base by one mutation, or is a file that must open and be handled safely. Stage read means ReadLocked fails, unlock means UnlockWithPassphrase fails, open means both succeed.",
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

    /// <summary>
    /// Flips bit 0 of one byte of the head link's LinkSignature, and checks that the file then differs from the base in exactly
    /// that byte of the signature.
    /// </summary>
    private static byte[] FlipLinkSignatureByte(byte[] file, UnlockedVault vault, int index)
    {
        var start = Locate(file, Lineage(), Link(0), Tag(5));
        var signature = vault.KeyBlock.Lineage[0].LinkSignature;
        if ((int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(start - 4)) != FormatLimits.EpochSignatureLength
            || !file.AsSpan(start, FormatLimits.EpochSignatureLength).SequenceEqual(signature))
        {
            throw new InvalidOperationException("The located bytes are not the link signature.");
        }

        var flipped = Flip(file, start + index);
        var differing = Enumerable.Range(0, file.Length).Where(i => file[i] != flipped[i]).ToArray();
        if (differing.Length != 1 || differing[0] - start != index)
        {
            throw new InvalidOperationException("The mutation is not one byte of the link signature.");
        }

        return flipped;
    }

    private static List<TlvElement> SwapFirstTwo(IReadOnlyList<TlvElement> children, ushort tag)
    {
        var result = children.Select(static c => c.Detach()).ToList();
        var indexes = Enumerable.Range(0, result.Count).Where(i => result[i].Tag == tag).Take(2).ToArray();
        if (indexes.Length != 2)
        {
            throw new InvalidOperationException($"There are not two elements 0x{tag:x4} to swap.");
        }

        (result[indexes[0]], result[indexes[1]]) = (result[indexes[1]], result[indexes[0]]);
        return result;
    }

    /// <summary>Swaps the first two elements with the given tag inside a key-block container; they must be adjacent.</summary>
    private static byte[] SwapKeyBlockElements(byte[] file, PathStep container, ushort tag)
    {
        var start = Locate(file, container);
        var end = start + (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(start - 4));
        var found = new List<(int Offset, int Length)>();
        for (var position = start; position + 7 <= end && found.Count < 2;)
        {
            var length = 7 + (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(position + 3));
            if (BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(position)) == tag)
            {
                found.Add((position, length));
            }

            position += length;
        }

        if (found.Count != 2 || found[0].Offset + found[0].Length != found[1].Offset)
        {
            throw new InvalidOperationException("The key block has no two adjacent elements to swap.");
        }

        var copy = (byte[])file.Clone();
        var first = file.AsSpan(found[0].Offset, found[0].Length);
        var second = file.AsSpan(found[1].Offset, found[1].Length);
        second.CopyTo(copy.AsSpan(found[0].Offset));
        first.CopyTo(copy.AsSpan(found[0].Offset + second.Length));
        return copy;
    }

    private readonly record struct PathStep(ushort Tag, int Index);

    private sealed record ObjectSpan(int Offset, int Length, byte[] Id);

    private sealed record FileLayout(int ManifestStart, int ManifestLength, IReadOnlyList<ObjectSpan> Objects);

    private sealed record ExpectedField(RecordField Field, FieldPlacement Placement, bool Masked, bool Editable, bool Searchable)
    {
        public IReadOnlyList<(PartPlacement Placement, bool Masked, bool Editable, bool Searchable)>? Parts { get; init; }
    }

    private sealed record CardCase(string Name, string Description, string Title, string CardType, IReadOnlyList<ExpectedField> Fields)
    {
        public RecordBody? Decoded { get; init; }
    }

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
