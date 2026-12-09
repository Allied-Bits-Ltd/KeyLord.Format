// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>Why a save refused a change set.</summary>
public enum EditRefusal
{
    /// <summary>
    /// The identifier is not that of a live object of this vault: it is unknown, deleted or removed. For
    /// <see cref="VaultChangeSet.DeleteQuarantined"/>, the identifier is not that of a quarantined object.
    /// </summary>
    UnknownObject,

    /// <summary>The object holds more than 64 KiB of data this reader does not understand; it can be read and deleted, not edited.</summary>
    UnknownDataTooLarge,

    /// <summary>
    /// The change would write a new version of a quarantined content object (a folder, record, attachment or chunk, or an object
    /// of an unknown Kind). Such an object is only replaced or removed with the user's consent, through
    /// <see cref="VaultChangeSet.DeleteQuarantined"/>. The writer's own device state and the deleted-set shards never cause
    /// this refusal: a save repairs them.
    /// </summary>
    QuarantinedObject,

    /// <summary>
    /// The change is not allowed for the object's Kind: an unknown Kind or a derived-identifier Kind cannot be edited, chunks are
    /// immutable, only folders, records and attachments can be moved, and only attachments have content to replace. An object
    /// at an identifier derived from the epoch (a shard, the epoch recipients, the re-ID key history, or the state of a known
    /// device) is refused this way whatever its Kind, including by <see cref="VaultChangeSet.DeleteQuarantined"/>.
    /// </summary>
    NotEditableKind,

    /// <summary>The new body has another Kind than the object.</summary>
    KindChange,

    /// <summary>
    /// The parent is not a live object of a suitable Kind (a folder for folders and records, a record for attachments), or the
    /// move would put a folder below itself.
    /// </summary>
    UnsuitableParent,

    /// <summary>The new Lamport value would exceed 2^62.</summary>
    LamportOverflow,

    /// <summary>The file would hold more than 500,000 objects.</summary>
    TooManyObjects,

    /// <summary>
    /// The vault was read after a pinned head or from a previously verified key block and its lineage has not been fully verified
    /// on this instance; call <see cref="UnlockedVault.VerifyLineage"/> first.
    /// </summary>
    LineageNotVerified,

    /// <summary>
    /// A key-bearing part of a group field (an SSH private or public key, a certificate, a chain, a certificate's private key or a
    /// PKCS#12 file) is new or changed and does not decode as the key material it must hold, for example a password pasted into a
    /// key box. Unchanged values are never checked. The refusal names the record.
    /// </summary>
    UndecodableKeyValue,

    /// <summary>
    /// The record would exceed the object limit (4 MiB of plaintext) even after its oldest history items that hold group values
    /// or key text were dropped. The refusal names the record; large content belongs in an attachment.
    /// </summary>
    RecordTooLarge,
}

/// <summary>A save refused a change set before anything was written; the vault is unchanged.</summary>
#pragma warning disable RCS1194 // The constructor shape is part of the public contract.
public sealed class EditRefusedException : InvalidOperationException
#pragma warning restore RCS1194
{
    /// <summary>Initializes a new instance of the <see cref="EditRefusedException"/> class.</summary>
    /// <param name="reason">Why the change set was refused.</param>
    /// <param name="objectId">The object the refusal concerns, if any.</param>
    public EditRefusedException(EditRefusal reason, Id16? objectId = null)
        : base(MessageFor(reason))
    {
        Reason = reason;
        ObjectId = objectId;
    }

    /// <summary>Gets why the change set was refused.</summary>
    public EditRefusal Reason { get; }

    /// <summary>Gets the object the refusal concerns, if any.</summary>
    public Id16? ObjectId { get; }

    private static string MessageFor(EditRefusal reason) => reason switch
    {
        EditRefusal.UnknownObject => "The object is not a live object of this vault.",
        EditRefusal.UnknownDataTooLarge => "The object holds data of a newer version and cannot be edited.",
        EditRefusal.QuarantinedObject => "The object is quarantined.",
        EditRefusal.NotEditableKind => "Objects of this Kind cannot be changed this way.",
        EditRefusal.KindChange => "An object keeps its Kind.",
        EditRefusal.UnsuitableParent => "The parent is not suitable for the object.",
        EditRefusal.LamportOverflow => "The object's clock cannot advance any further.",
        EditRefusal.TooManyObjects => "A vault holds at most 500,000 objects.",
        EditRefusal.LineageNotVerified => "The lineage has not been fully verified; call VerifyLineage first.",
        EditRefusal.UndecodableKeyValue => "A key value does not decode as key material.",
        EditRefusal.RecordTooLarge => "The record is too large; store large content as an attachment.",
        _ => "The change was refused.",
    };
}
