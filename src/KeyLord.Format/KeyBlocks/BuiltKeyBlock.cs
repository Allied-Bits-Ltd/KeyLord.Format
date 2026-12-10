// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;

/// <summary>A freshly built key block with its header and the keys of its epoch. It owns the keys.</summary>
internal sealed class BuiltKeyBlock : IDisposable
{
    /// <summary>Initializes a new instance of the <see cref="BuiltKeyBlock"/> class.</summary>
    /// <param name="header">The header that goes with the key block.</param>
    /// <param name="keyBlockBytes">The encoded key block.</param>
    /// <param name="keyBlock">The key block as parsed back from <paramref name="keyBlockBytes"/>.</param>
    /// <param name="keys">The keys of the new epoch; this instance takes ownership of them.</param>
    internal BuiltKeyBlock(VaultHeader header, byte[] keyBlockBytes, KeyBlock keyBlock, VaultKeys keys)
    {
        Header = header;
        KeyBlockBytes = keyBlockBytes;
        KeyBlock = keyBlock;
        Keys = keys;
    }

    /// <summary>Gets the header that goes with the key block.</summary>
    internal VaultHeader Header { get; }

    /// <summary>Gets the encoded key block.</summary>
    internal byte[] KeyBlockBytes { get; }

    /// <summary>Gets the key block as parsed back from <see cref="KeyBlockBytes"/>.</summary>
    internal KeyBlock KeyBlock { get; }

    /// <summary>Gets the keys of the new epoch, wiped by <see cref="Dispose"/>.</summary>
    internal VaultKeys Keys { get; }

    /// <summary>
    /// Gets a value indicating whether the ignorable elements the builder was asked to carry (root, <c>Lineage</c> container and
    /// links) were all dropped, because they exceeded 64 KiB or the key block with them exceeded its size limit.
    /// </summary>
    internal bool UnknownsDropped { get; init; }

    /// <summary>Wipes the keys of the epoch.</summary>
    public void Dispose() => Keys.Dispose();
}
