// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

/// <summary>The keys of one vault epoch, derived from the vault data key. Owns the VDK and wipes it on disposal.</summary>
internal sealed class VaultKeys : IDisposable
{
    private const int VdkLength = 32;

    private VaultKeys(SecretBuffer vdk, Id16 vaultId, uint epoch, EpochKeyPair epochKey)
    {
        Vdk = vdk;
        VaultId = vaultId;
        Epoch = epoch;
        EpochKey = epochKey;
    }

    /// <summary>Gets the vault ID.</summary>
    internal Id16 VaultId { get; }

    /// <summary>Gets the epoch every derivation of this instance is bound to.</summary>
    internal uint Epoch { get; }

    /// <summary>Gets the vault data key.</summary>
    internal SecretBuffer Vdk { get; }

    /// <summary>Gets the composite (ML-DSA-65 and ECDSA P-384) key pair of the epoch.</summary>
    internal EpochKeyPair EpochKey { get; }

    /// <summary>Creates the keys of an epoch from a vault data key and takes ownership of the key.</summary>
    /// <param name="vdk">The 32-byte vault data key. It is disposed with the result, or at once if this method throws.</param>
    /// <param name="vaultId">The vault ID.</param>
    /// <param name="epoch">The epoch (1 or more).</param>
    /// <returns>The keys.</returns>
    internal static VaultKeys FromVdk(SecretBuffer vdk, Id16 vaultId, uint epoch)
    {
        ArgumentNullException.ThrowIfNull(vdk);
        try
        {
            if (vdk.Length != VdkLength)
            {
                throw new ArgumentException("A vault data key is exactly 32 bytes.", nameof(vdk));
            }

            if (epoch == 0)
            {
                throw new ArgumentOutOfRangeException(nameof(epoch), "Epochs start at 1.");
            }

            var epochKey = EpochKeyPair.Derive(vdk.Span, vaultId, epoch);
            return new VaultKeys(vdk, vaultId, epoch, epochKey);
        }
        catch
        {
            vdk.Dispose();
            throw;
        }
    }

    /// <summary>Derives the key that seals one content version of an object.</summary>
    /// <param name="objectId">The object ID.</param>
    /// <param name="changeId">The change ID.</param>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    internal SecretBuffer ObjectKey(Id16 objectId, Id16 changeId) => KeyDerivation.ObjectKey(Vdk.Span, VaultId, Epoch, objectId, changeId);

    /// <summary>Derives the ID key of the epoch.</summary>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    internal SecretBuffer IdKey() => KeyDerivation.IdKey(Vdk.Span, VaultId, Epoch);

    /// <summary>Derives the conflict key of the epoch.</summary>
    /// <returns>A 32-byte key. The caller disposes it.</returns>
    internal SecretBuffer ConflictKey() => KeyDerivation.ConflictKey(Vdk.Span, VaultId, Epoch);

    /// <summary>Computes a derived identifier for the epoch.</summary>
    /// <param name="label">The label.</param>
    /// <returns>The identifier.</returns>
    internal Id16 DerivedId(ReadOnlySpan<byte> label)
    {
        using var idKey = IdKey();
        return KeyDerivation.DerivedId(idKey.Span, label);
    }

    /// <summary>Wipes the vault data key and the epoch key.</summary>
    public void Dispose()
    {
        EpochKey.Dispose();
        Vdk.Dispose();
    }
}
