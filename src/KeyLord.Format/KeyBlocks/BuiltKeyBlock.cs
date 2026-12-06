// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;

/// <summary>A freshly built key block with its header and the keys of its epoch.</summary>
/// <param name="Header">The header that goes with the key block.</param>
/// <param name="KeyBlockBytes">The encoded key block.</param>
/// <param name="KeyBlock">The key block as parsed back from <paramref name="KeyBlockBytes"/>.</param>
/// <param name="Keys">The keys of the new epoch, owned by this result and wiped by <see cref="Dispose"/>.</param>
internal sealed record BuiltKeyBlock(VaultHeader Header, byte[] KeyBlockBytes, KeyBlock KeyBlock, VaultKeys Keys) : IDisposable
{
    /// <summary>Wipes the keys of the epoch.</summary>
    public void Dispose() => Keys.Dispose();
}
