// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KeyLord.Format.Attachments;
using KeyLord.Format.Crypto;
using KeyLord.Format.IO;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.ReId;

/// <summary>
/// An open vault: its header, key block, manifest and objects, with the keys of the current epoch. Dispose it to lock the
/// vault.
/// </summary>
/// <remarks>
/// <para>
/// A successful save replaces the manifest, the objects, the device states and the tree with the saved state. An instance is
/// not safe for concurrent use.
/// </para>
/// <para>
/// Disposing wipes the keys and the byte arrays of the decoded objects (binary field values, identifier keys and data this
/// reader does not know), and drops the decoded objects, the tree, the device states and the quarantine list. Bodies obtained
/// before are invalid afterwards; their strings cannot be wiped. Every member except <see cref="Dispose"/> then throws
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class UnlockedVault : IDisposable
{
    private readonly VaultKeys _keys;
    private readonly VaultHeader _header;
    private readonly KeyBlock _keyBlock;
    private readonly KeyBlockSummary _keyBlockSummary;
    private IReadOnlyList<RecipientInfo> _recipients;
    private IReadOnlyList<QuarantinedObject> _quarantined;
    private IReadOnlyList<VaultObject> _objects;
    private IReadOnlyList<DeviceStateInfo> _deviceStates;
    private VaultTree _tree;
    private Manifest _manifest;
    private Dictionary<Id16, VaultObject> _byId;
    private HashSet<Id16> _sealedIds;
    private (Id16 DeviceId, DeletedSetView View)? _deletedSetView;
    private bool _disposed;
    private volatile bool _lineageVerified;

    /// <summary>Initializes a new instance of the <see cref="UnlockedVault"/> class. It only stores state; every check runs before.</summary>
    /// <param name="header">The header.</param>
    /// <param name="headerBytes">The encoded 32-byte header.</param>
    /// <param name="keyBlockBytes">The encoded key block.</param>
    /// <param name="keyBlock">The parsed key block.</param>
    /// <param name="keyBlockSummary">The public summary of the key block, which records how much of the lineage was verified.</param>
    /// <param name="keys">The keys of the current epoch; this instance takes ownership of them.</param>
    /// <param name="manifest">The manifest, with its unknown elements.</param>
    /// <param name="sealedInOrder">The sealed objects in file order, the manifest excluded.</param>
    /// <param name="objects">The decoded objects, in file order.</param>
    /// <param name="quarantined">The quarantined objects.</param>
    /// <param name="recipients">The verified epoch recipients, one per slot.</param>
    /// <param name="tree">The tree view of the objects.</param>
    /// <param name="context">The randomness and clock that later saves use.</param>
    internal UnlockedVault(
        VaultHeader header,
        byte[] headerBytes,
        byte[] keyBlockBytes,
        KeyBlock keyBlock,
        KeyBlockSummary keyBlockSummary,
        VaultKeys keys,
        Manifest manifest,
        IReadOnlyList<SealedObject> sealedInOrder,
        IReadOnlyList<VaultObject> objects,
        IReadOnlyList<QuarantinedObject> quarantined,
        IReadOnlyList<RecipientInfo> recipients,
        VaultTree tree,
        VaultContext context)
    {
        _header = header;
        HeaderBytes = headerBytes;
        KeyBlockBytes = keyBlockBytes;
        _keyBlock = keyBlock;
        _keys = keys;
        _manifest = manifest;
        SealedInOrder = sealedInOrder;
        _objects = objects;
        _quarantined = quarantined;
        _recipients = recipients;
        _tree = tree;
        Context = context;
        _byId = objects.ToDictionary(static o => o.ObjectId);
        _sealedIds = sealedInOrder.Select(static s => s.ObjectId).ToHashSet();
        _keyBlockSummary = keyBlockSummary;
        _lineageVerified = keyBlockSummary.LineageVerification != LineageVerification.AfterPin;
        _deviceStates = StatesOf(objects);
    }

    /// <summary>Gets the header.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public VaultHeader Header => Live(_header);

    /// <summary>Gets the key block of the current epoch.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public KeyBlock KeyBlock => Live(_keyBlock);

    /// <summary>Gets the vault information from the manifest.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public ManifestInfo Manifest => FullManifest.Info;

    /// <summary>Gets the objects that authenticated and decoded, in file order (ascending by identifier).</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public IReadOnlyList<VaultObject> Objects => Live(_objects);

    /// <summary>Gets the objects that are kept but not used.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public IReadOnlyList<QuarantinedObject> Quarantined => Live(_quarantined);

    /// <summary>Gets the public data of the key block, as the trust store pins it.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public KeyBlockSummary KeyBlockSummary => Live(_keyBlockSummary);

    /// <summary>
    /// Gets a value indicating whether every link signature of the lineage has been verified, now or earlier: true after
    /// <see cref="LineageVerification.Full"/> and <see cref="LineageVerification.PreviouslyVerified"/>, after a new vault was
    /// created, and after <see cref="VerifyLineage"/> succeeded. A save is refused while it is false.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public bool IsLineageFullyVerified
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _lineageVerified;
        }
    }

    /// <summary>Gets the epoch recipients, verified against the slots, one per slot in slot order.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public IReadOnlyList<RecipientInfo> Recipients => Live(_recipients);

    /// <summary>Gets the device states, one per writing device. Their content is unverified.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public IReadOnlyList<DeviceStateInfo> DeviceStates => Live(_deviceStates);

    /// <summary>
    /// Gets the tree view: effective parents after orphan and cycle repair, and hidden objects. Objects of unknown Kinds stay in
    /// the tree for cascades; consumers filter unknown Kinds and derived-ID Kinds out of display themselves.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public VaultTree Tree => Live(_tree);

    /// <summary>Gets the keys of the current epoch.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    internal VaultKeys Keys
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _keys;
        }
    }

    /// <summary>Gets the manifest with its unknown elements.</summary>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    internal Manifest FullManifest => Live(_manifest);

    /// <summary>Gets the randomness and clock used by saves.</summary>
    internal VaultContext Context { get; }

    /// <summary>Gets the encoded 32-byte header.</summary>
    internal byte[] HeaderBytes { get; }

    /// <summary>Gets the encoded key block.</summary>
    internal byte[] KeyBlockBytes { get; }

    /// <summary>Gets the sealed objects in file order, the manifest excluded, quarantined objects included.</summary>
    internal IReadOnlyList<SealedObject> SealedInOrder { get; private set; }

    /// <summary>Builds the tree view over decoded objects.</summary>
    /// <param name="objects">The decoded objects.</param>
    /// <returns>The tree.</returns>
    internal static VaultTree BuildTree(IEnumerable<VaultObject> objects)
        => VaultTree.Build(objects.Select(static o => new VaultTreeNode(o.ObjectId, o.Kind, o.Info.Parent, o.Info.Lamport, o.Info.DeviceId, o.ChangeId)));

    /// <summary>Begins a change set for this vault. Nothing changes until the change set is saved.</summary>
    /// <returns>The empty change set; its vault name starts as the current one.</returns>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public VaultChangeSet BeginChanges()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return new VaultChangeSet(this, Manifest.VaultName);
    }

    /// <summary>
    /// Saves the vault with a change set, without credentials: changed objects get new versions sealed under the current
    /// epoch, unchanged objects (quarantined ones and objects of newer versions included) are copied byte for byte, the
    /// writer's device state and the manifest are rewritten, and the header and key block are copied unchanged.
    /// </summary>
    /// <remarks>
    /// The whole new state is built before the first byte is written, so a refused change set writes nothing. The vault takes
    /// the new state only after the last byte has been written and <paramref name="destination"/> has been flushed; after any
    /// exception it is unchanged and can be saved again.
    /// </remarks>
    /// <param name="changes">A change set of this vault that has not been saved yet.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="destination">The stream to write the whole file to; it is flushed but not disposed.</param>
    /// <param name="options">Device-local state; null for none.</param>
    /// <returns>What the save wrote and saw, returned only after the write (and the atomic replacement) succeeded.</returns>
    /// <exception cref="EditRefusedException">A change is not allowed; nothing was written.</exception>
    /// <exception cref="ArgumentException">
    /// The change set belongs to another vault, the destination is not writable, or a body, name or writer value breaks a format
    /// rule.
    /// </exception>
    /// <exception cref="InvalidOperationException">The change set has already been saved, or a content stream cannot be read again.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public SaveReport Save(VaultChangeSet changes, WriterIdentity writer, Stream destination, SaveOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(changes);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(destination);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!destination.CanWrite)
        {
            throw new ArgumentException("The destination is not writable.", nameof(destination));
        }

        var result = SaveEngine.Build(this, changes, writer, options ?? new SaveOptions());
        Write(destination, result);
        destination.Flush();
        Commit(result, changes);
        return result.Report;
    }

    /// <summary>
    /// Saves the vault with a change set, as <see cref="Save"/> does, and replaces the file atomically. The vault takes the new
    /// state only after the replacement succeeded; after any exception it is unchanged and can be saved again.
    /// </summary>
    /// <param name="changes">A change set of this vault that has not been saved yet.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="path">The vault file to create or replace.</param>
    /// <param name="writeOptions">Backup and fallback settings of the atomic replacement; null for the defaults.</param>
    /// <param name="options">Device-local state; null for none.</param>
    /// <returns>What the save wrote and saw, returned only after the write (and the atomic replacement) succeeded.</returns>
    /// <exception cref="EditRefusedException">A change is not allowed; nothing was written.</exception>
    /// <exception cref="ArgumentException">The change set belongs to another vault, or a value breaks a format rule.</exception>
    /// <exception cref="InvalidOperationException">The change set has already been saved, or a content stream cannot be read again.</exception>
    /// <exception cref="IOException">The file could not be replaced.</exception>
    /// <exception cref="UnauthorizedAccessException">The file or its folder cannot be written.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public SaveReport SaveToFile(VaultChangeSet changes, WriterIdentity writer, string path, AtomicWriteOptions? writeOptions = null, SaveOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(changes);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentException.ThrowIfNullOrEmpty(path);
        ObjectDisposedException.ThrowIf(_disposed, this);

        var result = SaveEngine.Build(this, changes, writer, options ?? new SaveOptions());
        AtomicFileWriter.Write(path, stream => Write(stream, result), writeOptions);
        Commit(result, changes);
        return result.Report;
    }

    /// <summary>
    /// Changes the protection of the vault (a ChangeProtection): writes the file of a new epoch with a fresh vault data key, the
    /// passphrase slots of <paramref name="change"/> and every object resealed under the new key block.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every kept slot's current passphrase is verified first (one Argon2id run each). The whole new file is then built in memory
    /// and read back with the new data key before the first byte is written. On any exception this vault is unchanged and
    /// usable, and its keys are intact. After the file has been written and flushed this vault is disposed, which wipes its keys;
    /// continue with <see cref="ProtectionChangeResult.Vault"/>.
    /// </para>
    /// <para>
    /// Damaged deleted-set shards and this device's own state are repaired as in a save, then moved to the new epoch's
    /// identifiers. Quarantined objects at identifiers derived from the old epoch are dropped and reported
    /// (<see cref="ProtectionChangeReport.DroppedDerivedIdQuarantined"/>). Other quarantined objects that authenticated are
    /// resealed unchanged and stay quarantined; those that did not authenticate cannot be resealed, so the change is refused
    /// unless <see cref="ProtectionChange.DeleteUnreadableQuarantined"/> is set, which deletes them into the deleted set.
    /// </para>
    /// <para>
    /// A change that removes a slot, or changes a passphrase with <see cref="ProtectionChange.TreatPassphraseChangeAsRemoval"/>,
    /// re-IDs the vault: every object and change identifier is renamed under the new epoch's ID key, in the headers and in place
    /// in the plaintexts (quarantined objects only in their headers), the deleted-set shards are rebuilt from their mapped
    /// entries, and the re-ID key history records the new key. <see cref="ProtectionChangeReport.ObjectIdMap"/> and
    /// <see cref="ProtectionChangeReport.ChangeIdMap"/> list the renaming of the objects carried; <see cref="ReIdMapFor"/> maps
    /// any other device-local identifier; the maps must stay device-local. Held shard versions
    /// (<see cref="SaveOptions.LastValidShard"/>) are replaced with the new epoch's shards afterwards. A valid shard over the
    /// unknown-data limit is its own input of the rebuild, while without re-ID it is repaired.
    /// </para>
    /// </remarks>
    /// <param name="change">The new slot set.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="destination">The stream to write the whole file to; it is flushed but not disposed.</param>
    /// <param name="options">Device-local state, as for a save; null for none.</param>
    /// <returns>The vault in the new epoch, read back from the written file, and the report.</returns>
    /// <exception cref="ProtectionChangeException">The change was refused; nothing was written.</exception>
    /// <exception cref="ArgumentException">
    /// The destination is not writable, or a new or changed slot or a writer value breaks a format rule.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">Unicode normalization is not available (globalization invariant mode).</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public ProtectionChangeResult ChangeProtection(ProtectionChange change, WriterIdentity writer, Stream destination, SaveOptions? options = null)
        => ChangeProtection(change, writer, destination, options, Argon2id.Derive, FormatLimits.MaxKeyBlockLength);

    /// <summary>
    /// Changes the protection of the vault as <see cref="ChangeProtection(ProtectionChange, WriterIdentity, Stream, SaveOptions?)"/>
    /// does and replaces the file atomically. When <paramref name="writeOptions"/> names a backup path, the backup is replaced
    /// with a copy of the <em>new</em> file after the replacement succeeded, because the old file opens with credentials that
    /// were just removed or changed (<see cref="ProtectionChangeReport.BackupReplaced"/>).
    /// </summary>
    /// <param name="change">The new slot set.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="path">The vault file to create or replace.</param>
    /// <param name="writeOptions">Backup and fallback settings; null for the defaults.</param>
    /// <param name="options">Device-local state, as for a save; null for none.</param>
    /// <returns>The vault in the new epoch, read back from the written file, and the report.</returns>
    /// <exception cref="ProtectionChangeException">The change was refused; nothing was written.</exception>
    /// <exception cref="ArgumentException">A new or changed slot or a writer value breaks a format rule.</exception>
    /// <exception cref="PlatformNotSupportedException">Unicode normalization is not available (globalization invariant mode).</exception>
    /// <exception cref="IOException">The file could not be replaced; it and the backup are unchanged.</exception>
    /// <exception cref="UnauthorizedAccessException">The file or its folder cannot be written.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public ProtectionChangeResult ChangeProtectionToFile(
        ProtectionChange change,
        WriterIdentity writer,
        string path,
        AtomicWriteOptions? writeOptions = null,
        SaveOptions? options = null)
        => ChangeProtectionToFile(change, writer, path, writeOptions, options, Argon2id.Derive);

    /// <summary>Changes the protection with the given key derivation function and key-block size limit.</summary>
    /// <param name="change">The new slot set.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="destination">The stream to write to.</param>
    /// <param name="options">Device-local state; null for none.</param>
    /// <param name="deriveKey">The key derivation function of the passphrase slots.</param>
    /// <param name="maxKeyBlockLength">The longest key block allowed; tests set less than 8 MiB.</param>
    /// <param name="maxObjects">The most objects the new file may hold; tests set less than 500,000.</param>
    /// <param name="alterSealed">Changes the sealed objects before the file is assembled; tests inject sealing faults with it.</param>
    /// <returns>The vault in the new epoch and the report.</returns>
    internal ProtectionChangeResult ChangeProtection(
        ProtectionChange change,
        WriterIdentity writer,
        Stream destination,
        SaveOptions? options,
        KdfFunction deriveKey,
        int maxKeyBlockLength = FormatLimits.MaxKeyBlockLength,
        int maxObjects = FormatLimits.MaxObjects,
        Func<SealedObject[], SealedObject[]>? alterSealed = null)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(destination);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!destination.CanWrite)
        {
            throw new ArgumentException("The destination is not writable.", nameof(destination));
        }

        var build = ProtectionEngine.Build(this, change, writer, options ?? new SaveOptions(), deriveKey, maxKeyBlockLength, maxObjects, alterSealed);
        try
        {
            destination.Write(build.Bytes);
            destination.Flush();
        }
        catch
        {
            build.Vault.Dispose();
            throw;
        }

        Dispose();
        return new ProtectionChangeResult(build.Vault, build.Report);
    }

    /// <summary>Changes the protection and replaces the file, with the given key derivation function, size limit and replace step.</summary>
    /// <param name="change">The new slot set.</param>
    /// <param name="writer">The writing application and device.</param>
    /// <param name="path">The vault file to create or replace.</param>
    /// <param name="writeOptions">Backup and fallback settings; null for the defaults.</param>
    /// <param name="options">Device-local state; null for none.</param>
    /// <param name="deriveKey">The key derivation function of the passphrase slots.</param>
    /// <param name="maxKeyBlockLength">The longest key block allowed.</param>
    /// <param name="maxObjects">The most objects the new file may hold.</param>
    /// <param name="replace">The atomic replace step (temporary file, target); null for the platform's.</param>
    /// <param name="alterSealed">Changes the sealed objects before the file is assembled; tests inject sealing faults with it.</param>
    /// <param name="replaceBackup">Replaces the backup (path, bytes of the new file) and returns whether it did; null for the platform's. Tests inject failures with it.</param>
    /// <returns>The vault in the new epoch and the report.</returns>
    internal ProtectionChangeResult ChangeProtectionToFile(
        ProtectionChange change,
        WriterIdentity writer,
        string path,
        AtomicWriteOptions? writeOptions,
        SaveOptions? options,
        KdfFunction deriveKey,
        int maxKeyBlockLength = FormatLimits.MaxKeyBlockLength,
        int maxObjects = FormatLimits.MaxObjects,
        Action<string, string>? replace = null,
        Func<SealedObject[], SealedObject[]>? alterSealed = null,
        Func<string, byte[], bool>? replaceBackup = null)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentException.ThrowIfNullOrEmpty(path);
        ObjectDisposedException.ThrowIf(_disposed, this);

        var build = ProtectionEngine.Build(this, change, writer, options ?? new SaveOptions(), deriveKey, maxKeyBlockLength, maxObjects, alterSealed);
        try
        {
            // The backup is not handed to the replacement: it would receive the old file before a replacement that may fail.
            var mainOptions = writeOptions is null ? null : writeOptions with { BackupPath = null };
            void Content(Stream stream) => stream.Write(build.Bytes);
            if (replace is null)
            {
                AtomicFileWriter.Write(path, Content, mainOptions);
            }
            else
            {
                AtomicFileWriter.Write(path, Content, mainOptions, replace);
            }
        }
        catch
        {
            build.Vault.Dispose();
            throw;
        }

        var backupReplaced = false;
        try
        {
            backupReplaced = writeOptions?.BackupPath is { } backupPath && (replaceBackup ?? ReplaceBackup)(backupPath, build.Bytes);
        }
#pragma warning disable CA1031 // The new file is already in place: any non-fatal failure of the backup is only reported, so the result is not lost.
        catch (Exception ex) when (ex is not (OutOfMemoryException or StackOverflowException or AccessViolationException))
#pragma warning restore CA1031
        {
            backupReplaced = false;
        }
        finally
        {
            Dispose();
        }

        return new ProtectionChangeResult(build.Vault, build.Report with { BackupReplaced = backupReplaced });
    }

    /// <summary>
    /// Verifies every link signature of the lineage, which a read after a pinned head skipped. On success
    /// <see cref="IsLineageFullyVerified"/> becomes true. It is safe to call from another thread: it reads only the immutable key
    /// block, and the flag is volatile.
    /// </summary>
    /// <exception cref="VaultFormatException">A rule or a signature does not hold (<see cref="FormatError.Tampered"/>); the flag stays false.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public void VerifyLineage()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var keyBlock = _keyBlock;
        LineageValidator.Validate(_header.VaultId, keyBlock);
        _lineageVerified = true;
    }

    /// <summary>Finds an object that authenticated and decoded.</summary>
    /// <param name="id">The object identifier.</param>
    /// <returns>The object, or null.</returns>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public VaultObject? Find(Id16 id) => Live(_byId).GetValueOrDefault(id);

    /// <summary>
    /// Writes the content of an attachment to a new file. The chunks are unsealed again; the content is verified against the
    /// attachment's size and SHA-256 before the file appears under <paramref name="destinationPath"/>.
    /// </summary>
    /// <param name="attachmentId">The identifier of a decoded attachment.</param>
    /// <param name="destinationPath">The file to create; it must not exist.</param>
    /// <returns>The outcome; nothing is left at <paramref name="destinationPath"/> unless it is <see cref="AttachmentExtractStatus.Ok"/>.</returns>
    /// <exception cref="ArgumentException">The identifier is not that of a decoded attachment.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public AttachmentExtractStatus ExtractAttachment(Id16 attachmentId, string destinationPath)
        => ExtractAttachmentCore(attachmentId, (attachment, chunk) => AttachmentAssembler.Extract(attachmentId, attachment, chunk, destinationPath, Context.Random));

    /// <summary>
    /// Writes the content of an attachment to a caller-supplied stream, without creating any file. The content is verified
    /// before anything is written: a first pass unseals every chunk and checks the chunk order, the chunk parents, the
    /// attachment's size and its SHA-256 as <see cref="ExtractAttachment(Id16, string)"/> does, without writing; only when that
    /// succeeds does a second pass unseal the chunks again and write them to <paramref name="destination"/>.
    /// </summary>
    /// <remarks>
    /// Unless the result is <see cref="AttachmentExtractStatus.Ok"/>, nothing has been written to <paramref name="destination"/>.
    /// The stream is neither flushed nor disposed; its position is left after the last byte written. To keep the content off the
    /// disk, pass a stream that holds it in memory and clear that memory once done. A growing <see cref="MemoryStream"/> leaves
    /// copies of the content in the buffers it discards, so give it a buffer of the attachment's size up front (for example a
    /// <see langword="byte"/> array wrapped in a writable <see cref="MemoryStream"/>) and zero that buffer afterwards.
    /// </remarks>
    /// <param name="attachmentId">The identifier of a decoded attachment.</param>
    /// <param name="destination">The writable stream that receives the content.</param>
    /// <returns>The outcome; <paramref name="destination"/> receives the content only when it is <see cref="AttachmentExtractStatus.Ok"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="destination"/> is null.</exception>
    /// <exception cref="ArgumentException">The identifier is not that of a decoded attachment, or the stream cannot be written.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    /// <exception cref="IOException">
    /// Writing to <paramref name="destination"/> failed; other exceptions of the stream also pass through. The stream may then
    /// hold part of the verified content.
    /// </exception>
    public AttachmentExtractStatus ExtractAttachment(Id16 attachmentId, Stream destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(destination);
        return ExtractAttachmentCore(attachmentId, (attachment, chunk) => AttachmentAssembler.Extract(attachmentId, attachment, chunk, destination));
    }

    /// <summary>
    /// Finds the attachment and runs an extraction over it with a chunk lookup that unseals each chunk again and wipes the
    /// previous chunk's content as the next one is loaded, and the last one when the extraction ends.
    /// </summary>
    private AttachmentExtractStatus ExtractAttachmentCore(
        Id16 attachmentId,
        Func<AttachmentBody, Func<Id16, (ObjectInfo Info, ChunkBody Body)?>, AttachmentExtractStatus> extract)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Find(attachmentId) is not { Body: AttachmentBody attachment })
        {
            throw new ArgumentException("The identifier is not that of a decoded attachment.", nameof(attachmentId));
        }

        ReadOnlyMemory<byte> previous = default;
        try
        {
            return extract(
                attachment,
                id =>
                {
                    Wipe(previous);
                    var chunk = LoadChunk(id);
                    previous = chunk?.Body.Data ?? default;
                    return chunk;
                });
        }
        finally
        {
            Wipe(previous);
        }
    }

    /// <summary>
    /// Tells whether the deleted set holds an object: a valid deleted-set shard lists it and it is not an identifier derived
    /// from the epoch. An entry that names a derived identifier (a shard, the epoch recipients, the re-ID key history, or the
    /// state of a known device) is ignored, though it stays in its shard. Sync code applies deleted-set entries through this
    /// method.
    /// </summary>
    /// <param name="objectId">The object identifier.</param>
    /// <param name="ownDeviceId">The device of the caller; its state identifier is derived too.</param>
    /// <returns>True when the object is in the deleted set.</returns>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public bool DeletedSetContains(Id16 objectId, Id16 ownDeviceId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_deletedSetView is not { } cached || cached.DeviceId != ownDeviceId)
        {
            cached = (ownDeviceId, new DeletedSetView(_objects, DerivedIdSet.For(_keys, this, ownDeviceId)));
            _deletedSetView = cached;
        }

        return cached.View.Contains(objectId);
    }

    /// <summary>
    /// Returns the re-ID mapping of a re-ID epoch, built from that epoch's entry in the verified re-ID key history (Kind 9). The
    /// caller maps its device-local state with it: pending edits, seen change identifiers, review items and UI state.
    /// </summary>
    /// <param name="epoch">A re-ID epoch of the lineage.</param>
    /// <returns>The mapping; the caller disposes it, which wipes its copy of the ID key.</returns>
    /// <exception cref="ArgumentException">The history has no entry for that epoch, or the entry does not match the lineage.</exception>
    /// <exception cref="ObjectDisposedException">The vault has been disposed.</exception>
    public ReIdMap ReIdMapFor(uint epoch)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var history = _objects.FirstOrDefault(static o => o.Kind == ObjectKind.ReIdKeyHistory)?.Body as ReIdKeyHistoryBody;
        var entry = history?.Entries.FirstOrDefault(e => e.Epoch == epoch)
            ?? throw new ArgumentException("The re-ID key history has no entry for this epoch.", nameof(epoch));

        // The history was checked against the lineage on open; the check is repeated because it is cheap.
        var link = _keyBlock.Lineage.FirstOrDefault(l => l.Epoch == epoch && l.ReId);
        if (link?.IdKeyCommit is not { } commit
            || !CryptographicOperations.FixedTimeEquals(KeyDerivation.IdKeyCommit(entry.IdKey.Span), commit))
        {
            throw new ArgumentException("The re-ID key history entry does not match the lineage.", nameof(epoch));
        }

        return new ReIdMap(epoch, SecretBuffer.CopyOf(entry.IdKey.Span));
    }

    /// <summary>Tells whether the file holds an object with the given identifier, decoded or quarantined.</summary>
    /// <param name="id">The object identifier.</param>
    /// <returns>True if the identifier is taken.</returns>
    internal bool HoldsObject(Id16 id) => _sealedIds.Contains(id);

    /// <summary>
    /// Locks the vault: wipes the vault data key, the epoch key and the byte arrays of the decoded objects, and drops the
    /// decoded state. The sealed objects are kept.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _keys.Dispose();
        foreach (var vaultObject in _objects)
        {
            DecodedContentWiper.Wipe(vaultObject);
        }

        _objects = [];
        _byId = [];
        _deviceStates = [];
        _deletedSetView = null;
        _quarantined = [];
        _recipients = [];
        _tree = BuildTree([]);
        _manifest = null!;
    }

    private static DeviceStateInfo[] StatesOf(IEnumerable<VaultObject> objects)
        => objects
            .Where(static o => o.Body is DeviceStateBody)
            .Select(static o => new DeviceStateInfo(o.Info.DeviceId, (DeviceStateBody)o.Body))
            .ToArray();

    /// <summary>Replaces the backup with a copy of the new file; the caller reports a failure and keeps the written vault file valid.</summary>
    private static bool ReplaceBackup(string backupPath, byte[] bytes)
    {
        if (Path.GetDirectoryName(Path.GetFullPath(backupPath)) is { Length: > 0 } directory)
        {
            Directory.CreateDirectory(directory);
        }

        AtomicFileWriter.Write(backupPath, stream => stream.Write(bytes));
        return true;
    }

    private static void Wipe(ReadOnlyMemory<byte> data)
    {
        if (MemoryMarshal.TryGetArray(data, out var segment))
        {
            CryptographicOperations.ZeroMemory(segment.AsSpan());
        }
    }

    private T Live<T>(T value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return value;
    }

    private (ObjectInfo Info, ChunkBody Body)? LoadChunk(Id16 chunkId)
    {
        if (Find(chunkId) is not { Kind: ObjectKind.AttachmentChunk } stored || !stored.Sealed.TryUnseal(_keys, out var plaintext))
        {
            return null;
        }

        try
        {
            if (!ObjectPlaintextCodec.TryDecode(plaintext, out var decoded, out _) || decoded!.Info.Kind != ObjectKind.AttachmentChunk)
            {
                return null;
            }

            return BodyCodec.Decode(ObjectKind.AttachmentChunk, decoded.Body) is ChunkBody chunk ? (stored.Info, chunk) : null;
        }
        catch (Exception ex) when (LockedVault.IsDecodeFailure(ex))
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void Write(Stream destination, SaveResult result)
        => VaultAssembler.Write(destination, HeaderBytes, KeyBlockBytes, result.SealedManifest, result.SealedInOrder);

    /// <summary>
    /// Takes the saved state, including the quarantine list after the save (repaired objects leave it). The recipients are
    /// unchanged by a save.
    /// </summary>
    private void Commit(SaveResult result, VaultChangeSet changes)
    {
        _manifest = result.Manifest;
        _quarantined = result.Quarantined;
        SealedInOrder = result.SealedInOrder;
        _objects = result.Objects;
        _tree = result.Tree;
        _byId = result.Objects.ToDictionary(static o => o.ObjectId);
        _sealedIds = result.SealedInOrder.Select(static s => s.ObjectId).ToHashSet();
        _deviceStates = StatesOf(result.Objects);
        _deletedSetView = null;
        changes.MarkSaved();
    }
}
