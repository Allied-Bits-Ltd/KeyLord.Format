// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;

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
        Context = context;
        _byId = objects.ToDictionary(static o => o.ObjectId);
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

    /// <summary>Finds an object that authenticated and decoded.</summary>
    /// <param name="id">The object identifier.</param>
    /// <returns>The object, or null.</returns>
    public VaultObject? Find(Id16 id) => _byId.GetValueOrDefault(id);

    /// <summary>Wipes the vault data key and the epoch key.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _keys.Dispose();
        }
    }
}
