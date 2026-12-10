// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.VectorGenerator;

using System.Text.Json.Serialization;

#pragma warning disable SA1649, SA1402 // The file holds the documents of every vector.

// The JSON documents of the published test vectors. The generator writes them and the tests read them with the same context.
// Byte strings are lowercase hexadecimal. Identifiers are canonical UUID text (RFC 9562 byte order).

/// <summary>The fixed inputs of the composite epoch key vector.</summary>
internal sealed record T0Inputs(string VaultId, string Vdk, long Epoch);

/// <summary>The seeds, the P-384 scalar and the public keys of one epoch.</summary>
internal sealed record T0Keys(string EpochSeed, string EpochEcSeed, string EcScalar, string MlDsaPublicKey, string EcPoint, string EpochVerifyKey);

/// <summary>
/// The lineage link of the next epoch and its signatures, made with the epoch key of the vector (the link of epoch N is signed
/// with the key of epoch N - 1). <c>EvkVdk</c> is the data key of the next epoch, from which its <c>Evk</c> is derived.
/// </summary>
internal sealed record T0Link(
    long Epoch,
    string CoreDigest,
    string EvkVdk,
    string Evk,
    string PrevCoreDigest,
    bool ReId,
    string Message,
    string DeterministicSignature,
    string HedgedSignature);

/// <summary>A composite signature over the link message and whether it verifies.</summary>
internal sealed record T0Signature(string Name, string Description, string Signature, bool Valid);

/// <summary>The composite epoch key vector.</summary>
internal sealed record T0File(string Description, T0Inputs Inputs, T0Keys Keys, T0Link Link, IReadOnlyList<T0Signature> Signatures);

/// <summary>Argon2id cost parameters.</summary>
internal sealed record KdfModel(long MemoryKib, long Iterations, long Parallelism);

/// <summary>The fixed inputs of the passphrase slot vectors.</summary>
internal sealed record T1Inputs(
    string PassphraseNfc,
    string PassphraseNfd,
    string Salt,
    KdfModel Kdf,
    string VaultId,
    long Epoch,
    string Vdk,
    string SlotId,
    string WrapNonce);

/// <summary>One passphrase slot: hinted or without a hint.</summary>
internal sealed record T1Case(
    string Name,
    string? Hint,
    string P,
    string Evk,
    string PublicSlotData,
    string SlotContext,
    string S,
    string Kek,
    string WrappedVdk);

/// <summary>A slot copied from the first epoch into a forked core of the second epoch.</summary>
internal sealed record T1Fork(string Description, long Epoch, string VdkPrime, string Evk, string SlotContext, string Kek, bool Unwrap);

/// <summary>The vault fingerprint of the first epoch.</summary>
internal sealed record T1Fingerprint(string VaultId, string Evk1, string Bytes, string Digits);

/// <summary>The passphrase slot vectors.</summary>
internal sealed record T1File(string Description, T1Inputs Inputs, IReadOnlyList<T1Case> Cases, T1Fork Fork, T1Fingerprint Fingerprint);

/// <summary>The fixed inputs of the object sealing vector.</summary>
internal sealed record T4Inputs(string Vdk, string VaultId, long Epoch, string KeyblockId, string ObjectId, string ChangeId, string Nonce, string Plaintext);

/// <summary>The sealing outputs.</summary>
internal sealed record T4Outputs(string ObjectKey, string Aad, string Sealed, string SealedDigest);

/// <summary>The derived identifier of a device state.</summary>
internal sealed record T4DeviceStateId(string DeviceId, string Id);

/// <summary>The derived identifiers of one epoch.</summary>
internal sealed record T4DerivedIds(string EpochRecipients, string ReIdKeyHistory, string DeletedShard00, T4DeviceStateId DeviceState);

/// <summary>The key block identifier derived from a core digest.</summary>
internal sealed record T4KeyBlock(string CoreDigest, string KeyblockId);

/// <summary>A lineage link message and its signature, made with the key of the previous epoch.</summary>
internal sealed record T4Link(
    long Epoch,
    string CoreDigest,
    string Evk,
    string PrevCoreDigest,
    bool ReId,
    string IdKeyCommit,
    long SignerEpoch,
    string SignerVdk,
    string SignerEvk,
    string Message,
    string Signature);

/// <summary>The keys, identifiers and link derived from the data key.</summary>
internal sealed record T4Derivations(
    string EpochSeed,
    string Evk,
    string ConflictKey,
    string IdKey,
    T4DerivedIds DerivedIds,
    string IdKeyCommit,
    T4KeyBlock KeyBlock,
    T4Link Link);

/// <summary>The object sealing vector.</summary>
internal sealed record T4File(string Description, T4Inputs Inputs, T4Outputs Outputs, T4Derivations Derivations);

/// <summary>An object of the small vault, as the listing names it.</summary>
internal sealed record T5Object(
    string ObjectId,
    long Kind,
    string KindName,
    string? Parent,
    string ChangeId,
    string? Title,
    string? Name,
    long? PreviousKind,
    string SealedDigest);

/// <summary>The attachment of the small vault.</summary>
internal sealed record T5Attachment(string ObjectId, string Name, long Size, string Sha256, IReadOnlyList<string> Chunks);

/// <summary>The device counter of a device state.</summary>
internal sealed record T5Device(string DeviceId, long Counter);

/// <summary>The number of objects of each kind.</summary>
internal sealed record T5Counts(
    int Folders,
    int Records,
    int CustomFields,
    int Attachments,
    int Chunks,
    int Tombstones,
    int DeletedSetShards,
    int DeviceStates,
    int EpochRecipients);

/// <summary>The small vault vector.</summary>
internal sealed record T5File(
    string Description,
    string Passphrase,
    KdfModel Kdf,
    long ManifestRevision,
    int ObjectCount,
    T5Counts Counts,
    IReadOnlyList<T5Device> Devices,
    T5Attachment Attachment,
    IReadOnlyList<T5Object> Objects);

/// <summary>A part of a well-formed group with the placement the reader must give it.</summary>
internal sealed record T5aPart(string PartId, string Storage, string Value, string Placement, bool Masked, bool Editable, bool Searchable);

/// <summary>
/// A field of a card handling case with the placement the reader must give it. A group lists its parts; a malformed group
/// gives its encoded <c>Group</c> element as the value and the reason it is malformed.
/// </summary>
internal sealed record T5aField(string FieldId, string Storage, string Value, string Placement, bool Masked, bool Editable, bool Searchable)
{
    /// <summary>Gets the parts of a well-formed group; null for other values.</summary>
    public IReadOnlyList<T5aPart>? Parts { get; init; }

    /// <summary>Gets the reason a group is malformed; null for other values.</summary>
    public string? MalformedReason { get; init; }
}

/// <summary>A custom field of a card handling case and how the reader must treat it.</summary>
internal sealed record T5aCustomField(string Caption, bool Secret, string Storage, string Value, string? MalformedReason, bool Masked, bool Searchable);

/// <summary>A part value held in a history item.</summary>
internal sealed record T5aPartValue(string PartId, string Storage, string Value);

/// <summary>A field value held in a history item.</summary>
internal sealed record T5aHistoryField(string FieldId, string Storage, IReadOnlyList<T5aPartValue> Parts);

/// <summary>A key-change entry of a record; fingerprints are absent when the part was added or removed.</summary>
internal sealed record T5aKeyChange(string FieldId, string PartId, string? OldFingerprint, string? NewFingerprint);

/// <summary>One record of the card handling vector.</summary>
internal sealed record T5aCase(string Name, string Description, string ObjectId, string? Title, string? CardType, IReadOnlyList<T5aField> Fields)
{
    /// <summary>Gets the custom fields of the record; null when the case does not list them.</summary>
    public IReadOnlyList<T5aCustomField>? CustomFields { get; init; }

    /// <summary>Gets the history items of the record, oldest first, each as its list of fields; null when the case does not list them.</summary>
    public IReadOnlyList<IReadOnlyList<T5aHistoryField>>? History { get; init; }

    /// <summary>Gets the number of history items the record holds, when the case does not list them; null otherwise.</summary>
    public int? HistoryItemCount { get; init; }

    /// <summary>Gets the number of history items the writer dropped to stay within the object limit; null when the case does not list it.</summary>
    public int? DroppedHistoryItems { get; init; }

    /// <summary>Gets the key-change log of the record, oldest first; null when the case does not list it.</summary>
    public IReadOnlyList<T5aKeyChange>? KeyChanges { get; init; }

    /// <summary>Gets a value indicating whether the reader must quarantine the record.</summary>
    public bool Quarantined { get; init; }
}

/// <summary>The card handling vector.</summary>
internal sealed record T5aFile(string Description, string Passphrase, KdfModel Kdf, IReadOnlyList<T5aCase> Cases);

/// <summary>A key-bearing part of a record that the changed-key check reports as changed.</summary>
internal sealed record T5aChangedPart(string FieldId, int Index, string PartId);

/// <summary>
/// Two versions of a record, as complete object plaintexts, and the verdict of the changed-key check a device makes when it holds
/// the first and takes the second.
/// </summary>
internal sealed record T5aAuditCase(
    string Name,
    string Description,
    string Held,
    string Newer,
    bool Descends,
    bool ChangedKey,
    bool Alert,
    IReadOnlyList<T5aChangedPart> ChangedParts);

/// <summary>The fingerprint of a key-bearing part value.</summary>
internal sealed record T5aFingerprintCase(string Name, string Description, string Format, string PartId, string Value, bool Decodable, string Fingerprint);

/// <summary>The key-change vector: the changed-key check on pairs of record versions, and key fingerprints.</summary>
internal sealed record T5aKeyChangesFile(string Description, IReadOnlyList<T5aAuditCase> Cases, IReadOnlyList<T5aFingerprintCase> Fingerprints);

/// <summary>The fixed inputs of the re-ID vector.</summary>
internal sealed record T6Inputs(string IdKey, long Epoch);

/// <summary>An identifier and its mapping.</summary>
internal sealed record T6Mapping(string From, string To);

/// <summary>An object plaintext and its mapping under re-ID.</summary>
internal sealed record T6PlaintextCase(string Name, string Description, string Plaintext, string Mapped, IReadOnlyList<T6Mapping> ObjectIds, IReadOnlyList<T6Mapping> ChangeIds);

/// <summary>A deleted-set entry; <c>DeletedAt</c> in milliseconds since the Unix epoch.</summary>
internal sealed record T6Entry(string ObjectId, string FinalChangeId, long DeletedAt);

/// <summary>An old deleted-set shard that feeds the rebuild; all identifiers unmapped. <c>Entries</c> is null when a rule gives them.</summary>
internal sealed record T6ShardInput(string ChangeId, long Lamport, string DeviceId, long? ChangedAt, IReadOnlyList<T6Entry>? Entries);

/// <summary>
/// A rebuilt shard. <c>EncodedInfo</c> and <c>EncodedBody</c> are the complete encoded <c>ObjectInfo</c> and <c>Body</c> elements;
/// when they are not listed, their SHA-256 digests are.
/// </summary>
internal sealed record T6RebuiltShard(
    long Shard,
    string ChangeId,
    long Lamport,
    long ChangedAt,
    IReadOnlyList<string> Ancestors,
    int EntryCount,
    IReadOnlyList<T6Entry>? Entries,
    string? EncodedInfo,
    string? EncodedBody,
    string InfoSha256,
    string BodySha256);

/// <summary>A rebuild of deleted-set shards under re-ID; times in milliseconds since the Unix epoch.</summary>
internal sealed record T6ShardCase(string Name, string Description, long Now, long CoreCreated, IReadOnlyList<T6ShardInput> Inputs, IReadOnlyList<T6RebuiltShard> Rebuilt);

/// <summary>One device's view of a damaged shard: the last valid version it holds, the input it builds and the rebuilt shards.</summary>
internal sealed record T6DamagedDevice(string Name, T6ShardInput LastValid, T6ShardInput Input, IReadOnlyList<T6RebuiltShard> Rebuilt);

/// <summary>A damaged shard rebuilt on two devices that hold different valid versions.</summary>
internal sealed record T6DamagedCase(string Description, long Now, long CoreCreated, string DamagedChangeId, IReadOnlyList<T6Entry> Salvaged, IReadOnlyList<T6DamagedDevice> Devices);

/// <summary>A version of a shard: its header values and its encoded <c>Body</c> element.</summary>
internal sealed record T6Version(string ChangeId, long Lamport, string DeviceId, string EncodedBody);

/// <summary>Two versions of a shard with identical entries under different change identifiers, and the one both devices keep.</summary>
internal sealed record T6ConvergeCase(string Description, IReadOnlyList<T6Version> Versions, string Kept);

/// <summary>A re-ID with every one of the 256 old shards populated; the input entries follow a rule.</summary>
internal sealed record T6AllShardsCase(string Description, string EntryRule, int EntriesPerShard, long DeletedAt, long Now, long CoreCreated, IReadOnlyList<T6ShardInput> Inputs, IReadOnlyList<T6RebuiltShard> Rebuilt);

/// <summary>The re-ID vector.</summary>
internal sealed record T6File(
    string Description,
    T6Inputs Inputs,
    IReadOnlyList<T6PlaintextCase> Plaintexts,
    T6ShardCase Shards,
    T6DamagedCase DamagedShard,
    T6ConvergeCase IdenticalEntries,
    T6AllShardsCase AllShards);

/// <summary>A base vault of the negative cases.</summary>
internal sealed record T7Base(string Name, string File, string Description, string Passphrase, string? Hint, KdfModel Kdf);

/// <summary>A URL and the way a reader must treat it.</summary>
internal sealed record T7UrlCheck(string Value, string Action);

/// <summary>An attachment name and what a reader must make of it.</summary>
internal sealed record T7NameCheck(string Name, string Sanitized);

/// <summary>What a file that opens must show.</summary>
internal sealed record T7Observed(string? DisplayHint, IReadOnlyList<T7UrlCheck>? Urls, IReadOnlyList<T7NameCheck>? FileNames)
{
    /// <summary>Gets the objects the reader must quarantine; null when it must quarantine none.</summary>
    public IReadOnlyList<string>? Quarantined { get; init; }
}

/// <summary>One negative file, or one file that must open and be handled safely.</summary>
internal sealed record T7Case(string File, string Base, string Description, string Stage, string Expected, T7Observed? Observed);

/// <summary>The index of the negative cases.</summary>
internal sealed record T7File(string Description, IReadOnlyList<T7Base> Bases, IReadOnlyList<T7Case> Cases);

/// <summary>
/// The six equality fields of a lineage link (<c>LinkIdentity</c>); <c>IdKeyCommit</c> is null unless <c>ReId</c> is set.
/// </summary>
internal sealed record T8Link(long Epoch, string CoreDigest, string EpochVerifyKey, string PrevCoreDigest, bool ReId, string? IdKeyCommit);

/// <summary>A pinned slot (<c>PinnedSlot</c>). The hint is the raw hint; the label comes from the epoch recipients.</summary>
internal sealed record T8PinnedSlot(string SlotId, long SlotType, string? SlotContext, KdfModel? Kdf, string? KdfSalt, string? Hint, string? Label);

/// <summary>When an epoch was accepted, in Unix milliseconds.</summary>
internal sealed record T8EpochAcceptance(long Epoch, long AcceptedAt);

/// <summary>An identity removed at an epoch.</summary>
internal sealed record T8Revoked(string SlotId, long SlotType, long Epoch);

/// <summary>
/// A complete trust-store entry (<c>TrustEntry</c>). Identifiers are canonical UUID text, byte strings lowercase hexadecimal,
/// times Unix milliseconds, and <c>DeviceStates</c> is keyed by the device identifier.
/// </summary>
internal sealed record T8Pinned(
    string VaultId,
    string Fingerprint,
    T8Link Genesis,
    T8Link Head,
    string HeadKeyBlockId,
    string LineageDigest,
    long PinnedAt,
    long LastCurrent,
    IReadOnlyList<T8EpochAcceptance> EpochLog,
    IReadOnlyList<T8PinnedSlot> Slots,
    IReadOnlyList<T8Revoked> Revoked,
    IReadOnlyDictionary<string, long> DeviceStates,
    string DeviceId,
    IReadOnlyList<string> UnlockedSlots,
    string? LastSlot,
    long MaxRevision);

/// <summary>A slot kept under the same identifier with other public data, and what changed.</summary>
internal sealed record T8ChangedSlot(string SlotId, bool SaltChanged, bool ParametersChanged, bool HintChanged);

/// <summary>The expected verdict. Case and blocking reasons are the enumeration names.</summary>
internal sealed record T8Expected(
    string Case,
    IReadOnlyList<string> Blocking,
    IReadOnlyList<string> Added,
    IReadOnlyList<string> Removed,
    IReadOnlyList<T8ChangedSlot> Changed,
    long EpochsSpanned,
    bool AllowsAutomaticUnlock);

/// <summary>One trust decision: the pinned entry (null for none), the name of the key block in <c>KeyBlocks</c>, and the expected verdict.</summary>
internal sealed record T8Case(string Name, string Description, T8Pinned? Pinned, string KeyBlock, long Now, long? OwnCounterInFile, T8Expected Expected);

/// <summary>Two branches of a fork, by key-block name, and the index of the default branch, null for none.</summary>
internal sealed record T8ForkCase(string Name, string Description, string First, string Second, int? Default);

/// <summary>The trust-store vector. <c>KeyBlocks</c> maps each name to the hexadecimal header and key block (the file's first 32 + <c>keyblock_length</c> bytes).</summary>
internal sealed record T8File(string Description, IReadOnlyDictionary<string, string> KeyBlocks, IReadOnlyList<T8Case> Cases, IReadOnlyList<T8ForkCase> ForkCases);

/// <summary>The JSON serialization of every vector document.</summary>
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, WriteIndented = true)]
[JsonSerializable(typeof(T0File))]
[JsonSerializable(typeof(T1File))]
[JsonSerializable(typeof(T4File))]
[JsonSerializable(typeof(T5File))]
[JsonSerializable(typeof(T5aFile))]
[JsonSerializable(typeof(T5aKeyChangesFile))]
[JsonSerializable(typeof(T6File))]
[JsonSerializable(typeof(T7File))]
[JsonSerializable(typeof(T8File))]
internal sealed partial class VectorJsonContext : JsonSerializerContext
{
}
