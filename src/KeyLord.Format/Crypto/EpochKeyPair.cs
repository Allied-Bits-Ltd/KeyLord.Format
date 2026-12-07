// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

/// <summary>The Ed25519 key pair of one epoch. The private key is the 32-byte epoch seed (RFC 8032).</summary>
/// <remarks>
/// BouncyCastle keeps its own copy of the seed inside <see cref="Ed25519PrivateKeyParameters"/>, which this type cannot wipe;
/// the copy this type hands to it is pinned and wiped.
/// </remarks>
internal sealed class EpochKeyPair : IDisposable
{
    private const int SeedLength = 32;
    private const int PublicKeyLength = 32;
    private const int SignatureLength = 64;

    private readonly SecretBuffer _seed;
    private readonly byte[] _publicKey;

    private EpochKeyPair(SecretBuffer seed, byte[] publicKey)
    {
        _seed = seed;
        _publicKey = publicKey;
    }

    /// <summary>Gets the 32-byte public key (a copy).</summary>
    public byte[] PublicKey => (byte[])_publicKey.Clone();

    /// <summary>Creates a key pair from a 32-byte seed.</summary>
    /// <param name="seed32">The seed.</param>
    /// <returns>The key pair.</returns>
    public static EpochKeyPair FromSeed(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != SeedLength)
        {
            throw new ArgumentException("An Ed25519 seed is exactly 32 bytes.", nameof(seed32));
        }

        var seed = SecretBuffer.CopyOf(seed32);
        try
        {
            var publicKey = WithPrivateKeyCopy(seed.Span, static copy => new Ed25519PrivateKeyParameters(copy).GeneratePublicKey().GetEncoded());
            return new EpochKeyPair(seed, publicKey);
        }
        catch
        {
            seed.Dispose();
            throw;
        }
    }

    /// <summary>Derives the key pair of an epoch from the vault data key.</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID.</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>The key pair.</returns>
    public static EpochKeyPair Derive(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch)
    {
        using var seed = KeyDerivation.EpochSeed(vdk, vaultId, epoch);
        return FromSeed(seed.Span);
    }

    /// <summary>Verifies an Ed25519 signature. Any malformed input yields false; this method does not throw.</summary>
    /// <param name="publicKey">The 32-byte public key.</param>
    /// <param name="message">The signed message.</param>
    /// <param name="signature">The 64-byte signature.</param>
    /// <returns>True if the signature is valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PublicKeyLength || signature.Length != SignatureLength)
        {
            return false;
        }

        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(publicKey.ToArray()));
            verifier.BlockUpdate(message.ToArray(), 0, message.Length);
            return verifier.VerifySignature(signature.ToArray());
        }
#pragma warning disable CA1031 // Verification must never throw: every failure is "not valid".
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    /// <summary>Signs a message.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 64-byte signature.</returns>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        var messageCopy = message.ToArray();
        return WithPrivateKeyCopy(_seed.Span, copy =>
        {
            var signer = new Ed25519Signer();
            signer.Init(true, new Ed25519PrivateKeyParameters(copy));
            signer.BlockUpdate(messageCopy, 0, messageCopy.Length);
            return signer.GenerateSignature();
        });
    }

    /// <summary>Runs an action on a pinned copy of a private key and wipes the copy afterwards, also when the action throws.</summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="key">The private key.</param>
    /// <param name="action">The action; it must not keep the array.</param>
    /// <returns>The result of the action.</returns>
    internal static T WithPrivateKeyCopy<T>(ReadOnlySpan<byte> key, Func<byte[], T> action)
    {
        var copy = GC.AllocateArray<byte>(key.Length, pinned: true);
        try
        {
            key.CopyTo(copy);
            return action(copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>Wipes the seed.</summary>
    public void Dispose() => _seed.Dispose();
}
