// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// The changes of one save, recorded in order. Nothing is checked or read until <see cref="UnlockedVault.Save"/> or
/// <see cref="UnlockedVault.SaveToFile"/>, which apply the changes to the vault as it is then, refuse the whole set with an
/// <see cref="EditRefusedException"/> if any change is not allowed, and write every changed object once, as one new version.
/// </summary>
/// <remarks>
/// A change set belongs to the vault that began it. After a failed save it can be saved again; after a successful save it is
/// spent. Content streams are read during the save and are never disposed; a stream that cannot seek can be read only once,
/// so a change set holding one cannot be saved again after a failure that happened after reading it.
/// </remarks>
public sealed class VaultChangeSet
{
    private readonly List<ChangeOperation> _operations = [];
    private readonly HashSet<Id16> _issued = [];
    private string? _vaultName;
    private bool _saved;

    /// <summary>Initializes a new instance of the <see cref="VaultChangeSet"/> class.</summary>
    /// <param name="vault">The vault the changes apply to.</param>
    /// <param name="vaultName">The current vault name.</param>
    internal VaultChangeSet(UnlockedVault vault, string? vaultName)
    {
        Vault = vault;
        _vaultName = vaultName;
    }

    /// <summary>Gets or sets the vault name the save writes; it starts as the current name. Null removes the name.</summary>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public string? VaultName
    {
        get => _vaultName;
        set
        {
            ThrowIfSaved();
            _vaultName = value;
        }
    }

    /// <summary>Gets the vault the changes apply to.</summary>
    internal UnlockedVault Vault { get; }

    /// <summary>Gets the changes in the order they were made.</summary>
    internal IReadOnlyList<ChangeOperation> Operations => _operations;

    /// <summary>Gets a value indicating whether the change set has been saved successfully.</summary>
    internal bool IsSaved => _saved;

    /// <summary>Adds a folder.</summary>
    /// <param name="body">The folder.</param>
    /// <param name="parent">The parent folder; null for the root.</param>
    /// <returns>The identifier of the new folder.</returns>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public Id16 AddFolder(FolderBody body, Id16? parent)
    {
        ArgumentNullException.ThrowIfNull(body);
        return Add(id => new AddOperation(id, body, parent));
    }

    /// <summary>Adds a record.</summary>
    /// <param name="body">The record.</param>
    /// <param name="parent">The parent folder; null for the root.</param>
    /// <returns>The identifier of the new record.</returns>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public Id16 AddRecord(RecordBody body, Id16? parent)
    {
        ArgumentNullException.ThrowIfNull(body);
        return Add(id => new AddOperation(id, body, parent));
    }

    /// <summary>
    /// Replaces the body of an object. The Kind must stay the same. Unknown elements of the object information and of the
    /// plaintext root are kept; those of the body are taken from <paramref name="body"/>, so build it from the decoded body
    /// (for example with a <c>with</c> expression). For an attachment, the content (size, hash and chunks) is kept; change it
    /// with <see cref="ReplaceAttachmentContent"/>.
    /// </summary>
    /// <param name="objectId">The object.</param>
    /// <param name="body">The new body.</param>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public void Update(Id16 objectId, IObjectBody body)
    {
        ArgumentNullException.ThrowIfNull(body);
        Append(new UpdateOperation(objectId, body));
    }

    /// <summary>Moves a folder or record to another folder, or an attachment to another record.</summary>
    /// <param name="objectId">The object.</param>
    /// <param name="newParent">The new parent; null for the root (folders and records only).</param>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public void Move(Id16 objectId, Id16? newParent) => Append(new MoveOperation(objectId, newParent));

    /// <summary>
    /// Deletes an object and every live object below it along <c>Parent</c>, of any Kind. They become tombstones; attachment
    /// chunks are removed and recorded in the deleted set instead. Objects added in this change set are simply not written.
    /// </summary>
    /// <param name="objectId">The object.</param>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public void Delete(Id16 objectId) => Append(new DeleteOperation(objectId));

    /// <summary>
    /// Removes a quarantined content object with the user's consent. The save drops it from the file and records it in its
    /// deleted-set shard (its identifier, its change identifier and the save time), because a tombstone would need its Kind.
    /// Nothing below it is deleted: folders and records under it stay as orphans. Attachment chunks whose <c>Parent</c> is the
    /// object leave the file and go into the deleted set too. Other devices that hold a valid version of the object will be
    /// asked whether to keep it.
    /// </summary>
    /// <remarks>
    /// The save first refuses an identifier derived from the epoch, whatever sits there and whether or not it is quarantined
    /// (<see cref="EditRefusal.NotEditableKind"/>): the writer's own device state and the deleted-set shards are repaired by
    /// every save, and other objects at derived identifiers stay until the next change of protection drops them. It then
    /// refuses an identifier that is not that of a quarantined object (<see cref="EditRefusal.UnknownObject"/>), and a
    /// quarantined object whose Kind is still readable and is not a content Kind: a tombstone or a Kind 5, 6, 8 or 9 object
    /// (<see cref="EditRefusal.NotEditableKind"/>). Folders, records, attachments, chunks, unknown Kinds and objects whose Kind
    /// cannot be read may be removed.
    /// </remarks>
    /// <param name="objectId">The quarantined object.</param>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public void DeleteQuarantined(Id16 objectId) => Append(new DeleteQuarantinedOperation(objectId));

    /// <summary>Adds an attachment to a record. The content is read during the save.</summary>
    /// <param name="recordId">The record.</param>
    /// <param name="name">The file name; at most 255 characters.</param>
    /// <param name="content">The content, read from its current position to its end. It is not disposed.</param>
    /// <param name="mediaType">An informational media type, or null.</param>
    /// <returns>The identifier of the new attachment.</returns>
    /// <exception cref="ArgumentException">The content stream is not readable.</exception>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public Id16 AddAttachment(Id16 recordId, string name, Stream content, string? mediaType)
    {
        ArgumentNullException.ThrowIfNull(name);
        var source = AttachmentContent.Of(content, nameof(content));
        return Add(id => new AddAttachmentOperation(id, recordId, name, source, mediaType));
    }

    /// <summary>
    /// Replaces the content of an attachment. The content is read during the save; the old chunks are removed from the file and
    /// recorded in the deleted set.
    /// </summary>
    /// <param name="attachmentId">The attachment.</param>
    /// <param name="content">The new content, read from its current position to its end. It is not disposed.</param>
    /// <exception cref="ArgumentException">The content stream is not readable.</exception>
    /// <exception cref="InvalidOperationException">The change set has already been saved.</exception>
    public void ReplaceAttachmentContent(Id16 attachmentId, Stream content)
        => Append(new ReplaceContentOperation(attachmentId, AttachmentContent.Of(content, nameof(content))));

    /// <summary>Marks the change set as saved.</summary>
    internal void MarkSaved() => _saved = true;

    private Id16 Add(Func<Id16, ChangeOperation> create)
    {
        ThrowIfSaved();
        Id16 id;
        do
        {
            id = Id16.NewUuidV4(Vault.Context.Random);
        }
        while (Vault.HoldsObject(id) || !_issued.Add(id));

        _operations.Add(create(id));
        return id;
    }

    private void Append(ChangeOperation operation)
    {
        ThrowIfSaved();
        _operations.Add(operation);
    }

    private void ThrowIfSaved()
    {
        if (_saved)
        {
            throw new InvalidOperationException("The change set has already been saved; begin a new one.");
        }
    }
}

/// <summary>One recorded change.</summary>
/// <param name="ObjectId">The object the change concerns.</param>
internal abstract record ChangeOperation(Id16 ObjectId);

/// <summary>Adds a folder or a record.</summary>
internal sealed record AddOperation(Id16 ObjectId, IObjectBody Body, Id16? Parent) : ChangeOperation(ObjectId);

/// <summary>Replaces a body.</summary>
internal sealed record UpdateOperation(Id16 ObjectId, IObjectBody Body) : ChangeOperation(ObjectId);

/// <summary>Changes a parent.</summary>
internal sealed record MoveOperation(Id16 ObjectId, Id16? NewParent) : ChangeOperation(ObjectId);

/// <summary>Deletes an object and its descendants.</summary>
internal sealed record DeleteOperation(Id16 ObjectId) : ChangeOperation(ObjectId);

/// <summary>Removes a quarantined content object and records it in the deleted set.</summary>
internal sealed record DeleteQuarantinedOperation(Id16 ObjectId) : ChangeOperation(ObjectId);

/// <summary>Adds an attachment.</summary>
internal sealed record AddAttachmentOperation(Id16 ObjectId, Id16 RecordId, string Name, AttachmentContent Content, string? MediaType)
    : ChangeOperation(ObjectId);

/// <summary>Replaces the content of an attachment.</summary>
internal sealed record ReplaceContentOperation(Id16 ObjectId, AttachmentContent Content) : ChangeOperation(ObjectId);

/// <summary>The content stream of an attachment, rewound to where it started when a save is tried again.</summary>
internal sealed class AttachmentContent
{
    private readonly Stream _stream;
    private readonly long _start;
    private bool _read;

    private AttachmentContent(Stream stream)
    {
        _stream = stream;
        _start = stream.CanSeek ? stream.Position : -1;
    }

    /// <summary>Wraps a content stream.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="paramName">The parameter name for errors.</param>
    /// <returns>The wrapper.</returns>
    internal static AttachmentContent Of(Stream stream, string paramName)
    {
        ArgumentNullException.ThrowIfNull(stream, paramName);
        if (!stream.CanRead)
        {
            throw new ArgumentException("The content stream is not readable.", paramName);
        }

        return new AttachmentContent(stream);
    }

    /// <summary>Returns the stream positioned where the content starts.</summary>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">The stream has been read before and cannot seek.</exception>
    internal Stream Open()
    {
        if (_read)
        {
            if (!_stream.CanSeek)
            {
                throw new InvalidOperationException("The content stream of an attachment has been read already and cannot seek back.");
            }

            _stream.Position = _start;
        }

        _read = true;
        return _stream;
    }
}
