// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KeyLord.Format.Attachments;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// An open vault: its header, key block, manifest and objects, with the keys of the current epoch. Dispose it to wipe the keys.
/// </summary>
public sealed class UnlockedVault : IDisposable
{
    private readonly VaultKeys _keys;
    private readonly Dictionary<Id16, VaultObject> _byId;
    private bool _disposed;

    /// <summary>Initializes a new instance of the <see cref="UnlockedVault"/> class. It only stores state; every check runs before.</summary>
    /// <param name="header">The header.</param>
    /// <param name="headerBytes">The encoded 32-byte header.</param>
    /// <param name="keyBlockBytes">The encoded key block.</param>
    /// <param name="keyBlock">The parsed key block.</param>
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
        VaultKeys keys,
        Manifest manifest,
        IReadOnlyList<SealedObject> sealedInOrder,
        IReadOnlyList<VaultObject> objects,
        IReadOnlyList<QuarantinedObject> quarantined,
        IReadOnlyList<RecipientInfo> recipients,
        VaultTree tree,
        VaultContext context)
    {
        Header = header;
        HeaderBytes = headerBytes;
        KeyBlockBytes = keyBlockBytes;
        KeyBlock = keyBlock;
        _keys = keys;
        FullManifest = manifest;
        SealedInOrder = sealedInOrder;
        Objects = objects;
        Quarantined = quarantined;
        Recipients = recipients;
        Tree = tree;
        Context = context;
        _byId = objects.ToDictionary(static o => o.ObjectId);
        KeyBlockSummary = new KeyBlockSummary(header, keyBlock);
        DeviceStates = objects
            .Where(static o => o.Body is DeviceStateBody)
            .Select(static o => new DeviceStateInfo(o.Info.DeviceId, (DeviceStateBody)o.Body))
            .ToArray();
    }

    /// <summary>Gets the header.</summary>
    public VaultHeader Header { get; }

    /// <summary>Gets the key block of the current epoch.</summary>
    public KeyBlock KeyBlock { get; }

    /// <summary>Gets the vault information from the manifest.</summary>
    public ManifestInfo Manifest => FullManifest.Info;

    /// <summary>Gets the objects that authenticated and decoded, in file order (ascending by identifier).</summary>
    public IReadOnlyList<VaultObject> Objects { get; }

    /// <summary>Gets the objects that are kept but not used.</summary>
    public IReadOnlyList<QuarantinedObject> Quarantined { get; }

    /// <summary>Gets the public data of the key block, as the trust store pins it.</summary>
    public KeyBlockSummary KeyBlockSummary { get; }

    /// <summary>Gets the epoch recipients, verified against the slots, one per slot in slot order.</summary>
    public IReadOnlyList<RecipientInfo> Recipients { get; }

    /// <summary>Gets the device states, one per writing device. Their content is unverified.</summary>
    public IReadOnlyList<DeviceStateInfo> DeviceStates { get; }

    /// <summary>
    /// Gets the tree view: effective parents after orphan and cycle repair, and hidden objects. Objects of unknown Kinds stay in
    /// the tree for cascades; consumers filter unknown Kinds and derived-ID Kinds out of display themselves.
    /// </summary>
    public VaultTree Tree { get; }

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
    internal Manifest FullManifest { get; }

    /// <summary>Gets the randomness and clock used by saves.</summary>
    internal VaultContext Context { get; }

    /// <summary>Gets the encoded 32-byte header.</summary>
    internal byte[] HeaderBytes { get; }

    /// <summary>Gets the encoded key block.</summary>
    internal byte[] KeyBlockBytes { get; }

    /// <summary>Gets the sealed objects in file order, the manifest excluded, quarantined objects included.</summary>
    internal IReadOnlyList<SealedObject> SealedInOrder { get; }

    /// <summary>Builds the tree view over decoded objects.</summary>
    /// <param name="objects">The decoded objects.</param>
    /// <returns>The tree.</returns>
    internal static VaultTree BuildTree(IEnumerable<VaultObject> objects)
        => VaultTree.Build(objects.Select(static o => new VaultTreeNode(o.ObjectId, o.Kind, o.Info.Parent, o.Info.Lamport, o.Info.DeviceId, o.ChangeId)));

    /// <summary>Finds an object that authenticated and decoded.</summary>
    /// <param name="id">The object identifier.</param>
    /// <returns>The object, or null.</returns>
    public VaultObject? Find(Id16 id) => _byId.GetValueOrDefault(id);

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
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Find(attachmentId) is not { Body: AttachmentBody attachment })
        {
            throw new ArgumentException("The identifier is not that of a decoded attachment.", nameof(attachmentId));
        }

        ReadOnlyMemory<byte> previous = default;
        try
        {
            return AttachmentAssembler.Extract(
                attachmentId,
                attachment,
                id =>
                {
                    Wipe(previous);
                    var chunk = LoadChunk(id);
                    previous = chunk?.Body.Data ?? default;
                    return chunk;
                },
                destinationPath,
                Context.Random);
        }
        finally
        {
            Wipe(previous);
        }
    }

    /// <summary>Wipes the vault data key and the epoch key.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _keys.Dispose();
        }
    }

    private static void Wipe(ReadOnlyMemory<byte> data)
    {
        if (MemoryMarshal.TryGetArray(data, out var segment))
        {
            CryptographicOperations.ZeroMemory(segment.AsSpan());
        }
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
        catch (VaultFormatException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
