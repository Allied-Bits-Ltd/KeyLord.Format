// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.VectorGenerator;

using System.Text.Json.Serialization;

#pragma warning disable SA1649, SA1402 // The file holds the documents of every vector.

// The JSON documents of the published test vectors. The generator writes them and the tests read them with the same context.
// Byte strings are lowercase hexadecimal. Identifiers are canonical UUID text (RFC 9562 byte order).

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

/// <summary>A field of a card handling case with the placement the reader must give it.</summary>
internal sealed record T5aField(string FieldId, string Storage, string Value, string Placement, bool Masked, bool Editable, bool Searchable);

/// <summary>One record of the card handling vector.</summary>
internal sealed record T5aCase(string Name, string Description, string Title, string CardType, IReadOnlyList<T5aField> Fields);

/// <summary>The card handling vector.</summary>
internal sealed record T5aFile(string Description, string Passphrase, KdfModel Kdf, IReadOnlyList<T5aCase> Cases);

/// <summary>A base vault of the negative cases.</summary>
internal sealed record T7Base(string Name, string File, string Description, string Passphrase, string? Hint, KdfModel Kdf);

/// <summary>A URL and the way a reader must treat it.</summary>
internal sealed record T7UrlCheck(string Value, string Action);

/// <summary>An attachment name and what a reader must make of it.</summary>
internal sealed record T7NameCheck(string Name, string Sanitized);

/// <summary>What a file that opens must show.</summary>
internal sealed record T7Observed(string? DisplayHint, IReadOnlyList<T7UrlCheck>? Urls, IReadOnlyList<T7NameCheck>? FileNames);

/// <summary>One negative file, or one file that must open and be handled safely.</summary>
internal sealed record T7Case(string File, string Base, string Description, string Stage, string Expected, T7Observed? Observed);

/// <summary>The index of the negative cases.</summary>
internal sealed record T7File(string Description, IReadOnlyList<T7Base> Bases, IReadOnlyList<T7Case> Cases);

/// <summary>The JSON serialization of every vector document.</summary>
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, WriteIndented = true)]
[JsonSerializable(typeof(T1File))]
[JsonSerializable(typeof(T4File))]
[JsonSerializable(typeof(T5File))]
[JsonSerializable(typeof(T5aFile))]
[JsonSerializable(typeof(T7File))]
internal sealed partial class VectorJsonContext : JsonSerializerContext
{
}
