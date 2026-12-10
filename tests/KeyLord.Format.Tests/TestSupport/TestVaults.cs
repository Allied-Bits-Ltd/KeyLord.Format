// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.TestSupport;

using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;
using KeyLord.Format.Vaults;

/// <summary>
/// Builds test vaults: through <see cref="VaultFile.CreateNew(NewVaultSpec, WriterIdentity, Stream)"/>, or part by part with
/// <see cref="KeyBlockBuilder"/>, <see cref="PassphraseSlot"/>, <see cref="OpaqueSlot"/> and <see cref="VaultAssembler"/>, so that
/// tests can inject faults. This file must not reference the test framework: the vector generator links it.
/// </summary>
internal static class TestVaults
{
    /// <summary>The default passphrase of test vaults.</summary>
    public const string Passphrase = "correct horse battery staple";

    /// <summary>The writer name of test vaults.</summary>
    public const string WriterName = "KeyLord.Format tests";

    /// <summary>The writer version of test vaults.</summary>
    public const string WriterVersion = "tests 1.0";

    /// <summary>The device label of test vaults.</summary>
    public const string DeviceLabel = "Test device";

    /// <summary>The fast Argon2id parameters of test vaults (the reader minimum).</summary>
    public static readonly KdfParameters Kdf = new(19_456, 2, 1);

    /// <summary>The fixed clock of test vaults.</summary>
    public static readonly DateTimeOffset Now = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);

    /// <summary>The device identifier of the test writer.</summary>
    public static readonly Id16 DeviceId = Id16.Parse("d0d0d0d0-0000-4000-8000-000000000001");

    /// <summary>Returns the test writer.</summary>
    public static WriterIdentity Writer(string? deviceLabel = DeviceLabel, Id16? deviceId = null)
        => new(deviceId ?? DeviceId, WriterName, WriterVersion, deviceLabel);

    /// <summary>Returns a repeatable context: deterministic randomness from <paramref name="seed"/> and the fixed clock.</summary>
    public static VaultContext Context(string seed = "test vault") => new(new DeterministicRandom(seed), new FixedTimeProvider(Now));

    /// <summary>Returns a passphrase slot specification with the fast test parameters.</summary>
    public static PassphraseSlotSpec Slot(string passphrase = Passphrase, string? hint = null, string? label = null)
        => new(passphrase.ToCharArray(), hint, label, Kdf);

    /// <summary>Creates a vault with <see cref="VaultFile"/>, using the test parameters, and returns its bytes.</summary>
    public static byte[] CreateNewBytes(out UnlockedVault vault, string seed = "test vault", string? vaultName = null, params PassphraseSlotSpec[] slots)
    {
        using var destination = new MemoryStream();
        vault = VaultFile.CreateNew(
            new NewVaultSpec(slots.Length == 0 ? [Slot()] : slots, vaultName),
            Writer(),
            destination,
            Context(seed),
            WriterCheckBypass.KdfMinimum);
        return destination.ToArray();
    }

    /// <summary>Builds a vault part by part.</summary>
    public static TestVault Build(TestVaultOptions? options = null) => TestVault.Create(options ?? new TestVaultOptions());
}

/// <summary>A slot of a type the library keeps opaquely, with the Kind 8 entry that goes with it.</summary>
/// <param name="SlotId">The slot identifier.</param>
/// <param name="SlotType">The slot type.</param>
/// <param name="TypeSpecific">The type-specific elements.</param>
/// <param name="Recipient">The Kind 8 entry; null to leave the slot without one.</param>
internal sealed record TestOpaqueSlot(Id16 SlotId, long SlotType, IReadOnlyList<TlvElement> TypeSpecific, RecipientEntry? Recipient);

/// <summary>A well-formed passphrase slot with the given key derivation function and random wrap fields, so it never unwraps.</summary>
/// <param name="SlotId">The slot identifier.</param>
/// <param name="KdfId">The key derivation function identifier.</param>
/// <param name="Kdf">The parameters, which may be outside the reader bounds.</param>
internal sealed record TestRawPassphraseSlot(Id16 SlotId, long KdfId, KdfParameters Kdf);

/// <summary>The options of <see cref="TestVaults.Build"/>.</summary>
internal sealed record TestVaultOptions
{
    /// <summary>Gets the seed of the deterministic random source.</summary>
    public string Seed { get; init; } = "test vault";

    /// <summary>Gets the passphrases; one passphrase slot is built for each.</summary>
    public IReadOnlyList<string> Passphrases { get; init; } = [TestVaults.Passphrase];

    /// <summary>Gets the opaque slots added to the core.</summary>
    public IReadOnlyList<TestOpaqueSlot> OpaqueSlots { get; init; } = [];

    /// <summary>Gets the Argon2id parameters of the passphrase slots; null means <see cref="TestVaults.Kdf"/>.</summary>
    public KdfParameters? PassphraseKdf { get; init; }

    /// <summary>Gets the passphrase slots with random wrap fields added to the core, each with a Kind 8 entry.</summary>
    public IReadOnlyList<TestRawPassphraseSlot> RawPassphraseSlots { get; init; } = [];

    /// <summary>Gets the <c>format_minor</c> of the header.</summary>
    public byte FormatMinor { get; init; }

    /// <summary>Gets a value indicating whether the vault is in epoch 2, reached by a re-ID from epoch 1.</summary>
    public bool ReIdSecondEpoch { get; init; }

    /// <summary>Gets a value indicating whether the vault is in epoch 3, reached by re-IDs from epoch 1 and from epoch 2.</summary>
    public bool ReIdThirdEpoch { get; init; }

    /// <summary>Gets the vault name.</summary>
    public string? VaultName { get; init; }

    /// <summary>Gets the fixed time of the vault; null means <see cref="TestVaults.Now"/>.</summary>
    public DateTimeOffset? Clock { get; init; }

    /// <summary>Gets the unknown ignorable elements written at the root of the last key block.</summary>
    public IReadOnlyList<TlvElement> KeyBlockRootUnknown { get; init; } = [];

    /// <summary>Gets the unknown ignorable elements written in the <c>Lineage</c> container of the last key block.</summary>
    public IReadOnlyList<TlvElement> LineageUnknown { get; init; } = [];

    /// <summary>Gets the unknown ignorable elements written in every link of the last key block.</summary>
    public IReadOnlyList<TlvElement> LinkUnknown { get; init; } = [];
}

/// <summary>A vault under construction. It owns the keys of its current epoch.</summary>
internal sealed class TestVault : IDisposable
{
    private readonly List<SealedObject> _objects = [];

    private TestVault(BuiltKeyBlock built, VaultContext context, TestVaultOptions options)
    {
        Header = built.Header;
        HeaderBytes = new byte[VaultHeader.Length];
        built.Header.WriteTo(HeaderBytes);
        KeyBlockBytes = built.KeyBlockBytes;
        KeyBlock = built.KeyBlock;
        Keys = built.Keys;
        Context = context;
        Options = options;
    }

    /// <summary>Gets the header.</summary>
    public VaultHeader Header { get; }

    /// <summary>Gets the encoded header; tests may change it to inject faults.</summary>
    public byte[] HeaderBytes { get; }

    /// <summary>Gets the encoded key block.</summary>
    public byte[] KeyBlockBytes { get; }

    /// <summary>Gets the parsed key block.</summary>
    public KeyBlock KeyBlock { get; }

    /// <summary>Gets the keys of the current epoch.</summary>
    public VaultKeys Keys { get; }

    /// <summary>Gets the context (randomness and clock).</summary>
    public VaultContext Context { get; }

    /// <summary>Gets the options the vault was built with.</summary>
    public TestVaultOptions Options { get; }

    /// <summary>Gets the time stamp of every change the builder writes.</summary>
    public VaultTimestamp Now => VaultTimestamp.FromDateTimeOffset(Context.Time.GetUtcNow());

    /// <summary>Gets the sealed objects, sorted by identifier.</summary>
    public IReadOnlyList<SealedObject> Objects => _objects;

    /// <summary>Gets the identifier of the epoch-recipients object.</summary>
    public Id16 RecipientsId => DerivedIds.EpochRecipients(Keys);

    /// <summary>Gets the identifier of the test writer's device state.</summary>
    public Id16 DeviceStateId => DerivedIds.DeviceState(Keys, TestVaults.DeviceId);

    /// <summary>Gets the identifier of the re-ID key history.</summary>
    public Id16 ReIdHistoryId => DerivedIds.ReIdKeyHistory(Keys);

    /// <summary>Gets or sets the manifest information; null means revision 1 by the test writer.</summary>
    public ManifestInfo? ManifestInfo { get; set; }

    /// <summary>Gets or sets the unknown root elements of the manifest.</summary>
    public IReadOnlyList<TlvElement> ManifestUnknownElements { get; set; } = [];

    /// <summary>Concatenates a file from its parts without any check, so that tests can reorder, drop or add objects.</summary>
    public static byte[] Concat(ReadOnlySpan<byte> header32, ReadOnlySpan<byte> keyBlock, SealedObject manifest, IEnumerable<SealedObject> objects)
    {
        using var stream = new MemoryStream();
        stream.Write(header32);
        stream.Write(keyBlock);
        stream.Write(manifest.Bytes.Span);
        foreach (var sealedObject in objects)
        {
            stream.Write(sealedObject.Bytes.Span);
        }

        return stream.ToArray();
    }

    /// <summary>Returns the ObjectInfo of a first version written by the test writer.</summary>
    public ObjectInfo Info(ObjectKind kind, Id16? parent = null, long lamport = 1, Id16? deviceId = null)
        => new(kind, lamport, deviceId ?? TestVaults.DeviceId, Now, [], parent, TestVaults.WriterVersion, null);

    /// <summary>Returns a fresh random change identifier.</summary>
    public Id16 NewChangeId() => Id16.Random(Context.Random);

    /// <summary>Returns a fresh random version-4 object identifier.</summary>
    public Id16 NewObjectId() => Id16.NewUuidV4(Context.Random);

    /// <summary>Seals an object without adding it.</summary>
    public SealedObject Seal(
        Id16 objectId,
        ObjectInfo info,
        IObjectBody body,
        IReadOnlyList<TlvElement>? unknownRoot = null,
        Id16? changeId = null,
        Id16? keyBlockId = null)
        => VaultAssembler.SealObject(
            Keys,
            keyBlockId ?? KeyBlock.KeyBlockId,
            objectId,
            changeId ?? NewChangeId(),
            info,
            body,
            unknownRoot ?? [],
            Context.Random);

    /// <summary>Seals arbitrary plaintext bytes without adding them, for malformed-plaintext tests.</summary>
    public SealedObject SealPlaintext(Id16 objectId, ReadOnlySpan<byte> plaintext, Id16? changeId = null, Id16? keyBlockId = null)
        => SealedObject.Seal(Keys, keyBlockId ?? KeyBlock.KeyBlockId, objectId, changeId ?? NewChangeId(), plaintext, Context.Random);

    /// <summary>Seals an object with a new identifier and adds it.</summary>
    public Id16 Add(ObjectInfo info, IObjectBody body, IReadOnlyList<TlvElement>? unknownRoot = null)
    {
        var objectId = NewObjectId();
        Put(Seal(objectId, info, body, unknownRoot));
        return objectId;
    }

    /// <summary>Adds a sealed object, replacing one with the same identifier.</summary>
    public void Put(SealedObject sealedObject)
    {
        ArgumentNullException.ThrowIfNull(sealedObject);
        Remove(sealedObject.ObjectId);
        _objects.Add(sealedObject);
        _objects.Sort(static (a, b) => a.ObjectId.CompareTo(b.ObjectId));
    }

    /// <summary>Removes the object with the given identifier, if present.</summary>
    public void Remove(Id16 objectId) => _objects.RemoveAll(o => o.ObjectId == objectId);

    /// <summary>Returns the stored object with the given identifier.</summary>
    public SealedObject Get(Id16 objectId) => _objects.Single(o => o.ObjectId == objectId);

    /// <summary>Recomputes the test writer's device state over the current objects, as a first save would.</summary>
    public void RefreshDeviceState()
    {
        Remove(DeviceStateId);
        var heads = _objects.Select(o => (o.ObjectId, o.ChangeId, KindOf(o))).ToArray();
        var introduced = heads.Where(static h => h.Item3 != ObjectKind.DeviceState).Select(static h => new IntroducedPair(h.ObjectId, h.ChangeId)).ToArray();
        var state = DeviceStateComputer.Next(null, Keys.Epoch, Now, heads, introduced, TestVaults.DeviceLabel);
        Put(Seal(DeviceStateId, Info(ObjectKind.DeviceState), state));
    }

    /// <summary>Seals the manifest over the current objects.</summary>
    public SealedObject SealManifest()
        => VaultAssembler.SealManifest(
            Keys,
            KeyBlock.KeyBlockId,
            ManifestInfo ?? new ManifestInfo(1, Now, TestVaults.WriterName, TestVaults.DeviceId, Options.VaultName),
            HeaderBytes,
            KeyBlockBytes,
            _objects,
            ManifestUnknownElements,
            Context.Random);

    /// <summary>Writes the file with a fresh manifest.</summary>
    public byte[] ToBytes()
    {
        using var stream = new MemoryStream();
        VaultAssembler.Write(stream, HeaderBytes, KeyBlockBytes, SealManifest(), _objects);
        return stream.ToArray();
    }

    /// <inheritdoc/>
    public void Dispose() => Keys.Dispose();

    internal static TestVault Create(TestVaultOptions options)
    {
        var context = options.Clock is { } clock
            ? new VaultContext(new DeterministicRandom(options.Seed), new FixedTimeProvider(clock))
            : TestVaults.Context(options.Seed);
        var random = context.Random;
        var now = VaultTimestamp.FromDateTimeOffset(context.Time.GetUtcNow());
        var vaultId = Id16.NewUuidV4(random);
        var passphraseIds = options.Passphrases.Select(_ => Id16.NewUuidV4(random)).ToArray();

        IReadOnlyList<Slot> CreateSlots(SlotBuildContext c)
        {
            var slots = new List<Slot>();
            for (var i = 0; i < options.Passphrases.Count; i++)
            {
                slots.Add(PassphraseSlot.Create(
                    passphraseIds[i],
                    options.Passphrases[i],
                    null,
                    options.PassphraseKdf ?? TestVaults.Kdf,
                    c.Vdk,
                    c.VaultId,
                    c.Epoch,
                    c.EpochVerifyKey.Span,
                    random,
                    bypass: WriterCheckBypass.KdfMinimum));
            }

            foreach (var raw in options.RawPassphraseSlots)
            {
                var salt = new byte[PassphraseSlot.MaxSaltLength];
                var nonce = new byte[Slot.WrapNonceLength];
                var wrapped = new byte[Slot.WrappedVdkLength];
                random.Fill(salt);
                random.Fill(nonce);
                random.Fill(wrapped);
                slots.Add(new PassphraseSlot(raw.SlotId, raw.KdfId, salt, raw.Kdf, null, nonce, wrapped, []));
            }

            foreach (var opaque in options.OpaqueSlots)
            {
                var nonce = new byte[Slot.WrapNonceLength];
                var wrapped = new byte[Slot.WrappedVdkLength];
                random.Fill(nonce);
                random.Fill(wrapped);
                slots.Add(OpaqueSlot.Create(opaque.SlotId, opaque.SlotType, opaque.TypeSpecific, nonce, wrapped));
            }

            return slots;
        }

        BuiltKeyBlock built;
        using (var vdk1 = NewVdk(random))
        {
            built = KeyBlockBuilder.Build(vaultId, 1, now, vdk1, CreateSlots, [], null, reId: false, random, formatMinor: options.FormatMinor);
        }

        var lastEpoch = options.ReIdThirdEpoch ? 3u : options.ReIdSecondEpoch ? 2u : 1u;
        var history = new List<ReIdKeyEntry>();
        for (var epoch = 2u; epoch <= lastEpoch; epoch++)
        {
            using var previous = built;
            using var vdk = NewVdk(random);
            built = KeyBlockBuilder.Build(
                vaultId, epoch, now, vdk, CreateSlots, previous.KeyBlock.Lineage, previous.Keys.EpochKey, reId: true, random, formatMinor: options.FormatMinor);
            using var idKey = built.Keys.IdKey();
            history.Add(new ReIdKeyEntry(epoch, idKey.Span.ToArray()));
        }

        if (options.KeyBlockRootUnknown.Count > 0 || options.LineageUnknown.Count > 0 || options.LinkUnknown.Count > 0)
        {
            // The unknown elements are outside the core and the link messages, so the keys and signatures stay valid.
            var links = built.KeyBlock.Lineage.Select(l => l with { UnknownElements = options.LinkUnknown }).ToArray();
            var bytes = KeyBlockCodec.TryEncode(
                built.KeyBlock.Core.EncodedElement.Span,
                links,
                null,
                options.KeyBlockRootUnknown,
                options.LineageUnknown,
                FormatLimits.MaxKeyBlockLength) ?? throw new InvalidOperationException("The test key block exceeds 8 MiB.");
            var header = built.Header with { KeyBlockLength = (uint)bytes.Length };
#pragma warning disable CA2000 // The same keys as before; the test vault takes them over below.
            built = new BuiltKeyBlock(header, bytes, KeyBlockCodec.Parse(bytes, header), built.Keys);
#pragma warning restore CA2000
        }

        var vault = new TestVault(built, context, options);
        var recipients = passphraseIds.Select(static id => new RecipientEntry(id))
            .Concat(options.RawPassphraseSlots.Select(static s => new RecipientEntry(s.SlotId)))
            .Concat(options.OpaqueSlots.Select(static s => s.Recipient).OfType<RecipientEntry>())
            .ToArray();
        vault.Put(vault.Seal(vault.RecipientsId, vault.Info(ObjectKind.EpochRecipients), new EpochRecipientsBody(built.KeyBlock.CoreDigest, recipients)));
        if (history.Count > 0)
        {
            vault.Put(vault.Seal(vault.ReIdHistoryId, vault.Info(ObjectKind.ReIdKeyHistory), new ReIdKeyHistoryBody(history)));
        }

        vault.RefreshDeviceState();
        return vault;
    }

    private static SecretBuffer NewVdk(IRandomSource random)
    {
        var vdk = SecretBuffer.Allocate(32);
        random.Fill(vdk.Span);
        return vdk;
    }

    private ObjectKind KindOf(SealedObject sealedObject)
    {
        if (!sealedObject.TryUnseal(Keys, out var plaintext))
        {
            return ObjectKind.Record;
        }

        return ObjectPlaintextCodec.TryDecode(plaintext, out var decoded, out _) ? decoded!.Info.Kind : ObjectKind.Record;
    }
}
