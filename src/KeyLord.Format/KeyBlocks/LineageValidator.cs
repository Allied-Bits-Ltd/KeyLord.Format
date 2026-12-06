// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

using KeyLord.Format.Crypto;

/// <summary>Checks that the lineage of a key block is valid. The check needs no secret and runs before any unlock.</summary>
public static class LineageValidator
{
    private static readonly byte[] ZeroDigest = new byte[32];

    /// <summary>
    /// Validates the lineage: the epochs run 1 to <c>Core.Epoch</c> without gaps, every link names the previous
    /// link's core digest (all zero for epoch 1), every signature verifies under the previous link's verify key (its own
    /// for epoch 1), and the last link matches the core's digest, verify key, <c>ReId</c> and <c>IdKeyCommit</c>.
    /// Links are taken in ascending epoch order, whatever their order in the file.
    /// </summary>
    /// <param name="vaultId">The vault identifier from the header.</param>
    /// <param name="keyBlock">The parsed key block.</param>
    /// <exception cref="VaultFormatException">A rule does not hold (<see cref="FormatError.Tampered"/>).</exception>
    public static void Validate(Id16 vaultId, KeyBlock keyBlock)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        var core = keyBlock.Core;
        var links = keyBlock.Lineage.OrderBy(static l => l.Epoch).ToArray();

        if (links.Length == 0 || links.Length != core.Epoch)
        {
            throw Tampered("The lineage does not hold one link per epoch up to the core's epoch.");
        }

        LineageLink? previous = null;
        for (var i = 0; i < links.Length; i++)
        {
            var link = links[i];
            if (link.Epoch != (uint)(i + 1))
            {
                throw Tampered("The lineage epochs are not consecutive from 1.");
            }

            var expectedPrev = previous?.CoreDigest ?? ZeroDigest;
            if (!link.PrevCoreDigest.AsSpan().SequenceEqual(expectedPrev))
            {
                throw Tampered("A link does not name the previous core digest.");
            }

            var message = LinkMessage.Build(
                vaultId,
                link.Epoch,
                link.CoreDigest,
                link.EpochVerifyKey,
                link.PrevCoreDigest,
                link.ReId,
                link.IdKeyCommit ?? Array.Empty<byte>());
            var verifyKey = previous?.EpochVerifyKey ?? link.EpochVerifyKey;
            if (!EpochKeyPair.Verify(verifyKey, message, link.LinkSignature))
            {
                throw Tampered("A link signature does not verify.");
            }

            previous = link;
        }

        var last = links[^1];
        var coreDigest = CoreDigest.Compute(vaultId, core.EncodedElement.Span);
        if (!last.CoreDigest.AsSpan().SequenceEqual(coreDigest) || !last.EpochVerifyKey.AsSpan().SequenceEqual(core.EpochVerifyKey.Span))
        {
            throw Tampered("The last link does not match the core.");
        }

        var commitsMatch = (last.IdKeyCommit, core.IdKeyCommit) switch
        {
            (null, null) => true,
            ({ } linkCommit, { } coreCommit) => linkCommit.AsSpan().SequenceEqual(coreCommit.Span),
            _ => false,
        };
        if (last.ReId != core.ReId || !commitsMatch)
        {
            throw Tampered("The last link's re-ID fields do not match the core.");
        }
    }

    private static VaultFormatException Tampered(string detail) => new(FormatError.Tampered, detail);
}
