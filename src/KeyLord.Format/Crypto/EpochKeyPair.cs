// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// The composite key pair of one epoch: ML-DSA-65 (FIPS 204) and ECDSA P-384. Its public key is the 2,049-byte
/// <c>EpochVerifyKey</c> (the ML-DSA-65 public key followed by the SEC1 uncompressed P-384 point), and its signatures are
/// 3,405 bytes (the ML-DSA-65 signature followed by the IEEE P1363 ECDSA signature), both over the same message.
/// </summary>
/// <remarks>
/// The private keys are the two seeds (32 bytes for ML-DSA-65, 64 bytes for P-384), each held in a pinned buffer that
/// <see cref="Dispose"/> wipes. BouncyCastle key objects are made from pinned, wiped copies of the seeds for each operation
/// and are not kept; their expanded ML-DSA key and the P-384 scalar cannot be wiped (the same residual as BouncyCastle's
/// Argon2 buffers). Nothing here reads a seed back from a BouncyCastle key.
/// </remarks>
internal sealed class EpochKeyPair : IDisposable
{
    private readonly SecretBuffer _mlDsaSeed;
    private readonly SecretBuffer _ecSeed;
    private readonly byte[] _publicKey;

    private EpochKeyPair(SecretBuffer mlDsaSeed, SecretBuffer ecSeed, byte[] publicKey)
    {
        _mlDsaSeed = mlDsaSeed;
        _ecSeed = ecSeed;
        _publicKey = publicKey;
    }

    /// <summary>Gets the 2,049-byte composite public key, the <c>EpochVerifyKey</c> (a copy).</summary>
    public byte[] PublicKey => (byte[])_publicKey.Clone();

    /// <summary>Creates a key pair from its two seeds.</summary>
    /// <param name="mlDsaSeed32">The 32-byte ML-DSA-65 KeyGen seed (<c>EpochSeed</c>).</param>
    /// <param name="ecSeed64">The 64-byte seed of the P-384 scalar (<c>EpochEcSeed</c>).</param>
    /// <returns>The key pair. It holds pinned copies of the seeds.</returns>
    /// <exception cref="ArgumentException">A seed has the wrong length.</exception>
    public static EpochKeyPair FromSeeds(ReadOnlySpan<byte> mlDsaSeed32, ReadOnlySpan<byte> ecSeed64)
    {
        if (mlDsaSeed32.Length != MlDsa65.SeedLength)
        {
            throw new ArgumentException("An ML-DSA-65 seed is exactly 32 bytes.", nameof(mlDsaSeed32));
        }

        if (ecSeed64.Length != EcdsaP384.SeedLength)
        {
            throw new ArgumentException("A P-384 seed is exactly 64 bytes.", nameof(ecSeed64));
        }

        var mlDsaSeed = SecretBuffer.CopyOf(mlDsaSeed32);
        SecretBuffer? ecSeed = null;
        try
        {
            ecSeed = SecretBuffer.CopyOf(ecSeed64);
            var publicKey = new byte[FormatLimits.EpochVerifyKeyLength];
            MlDsa65.FromSeed(mlDsaSeed.Span).GetPublicKeyEncoded().CopyTo(publicKey, 0);
            EcdsaP384.PublicPoint(EcdsaP384.ScalarFromSeed(ecSeed.Span)).CopyTo(publicKey, MlDsa65.PublicKeyLength);
            return new EpochKeyPair(mlDsaSeed, ecSeed, publicKey);
        }
        catch
        {
            mlDsaSeed.Dispose();
            ecSeed?.Dispose();
            throw;
        }
    }

    /// <summary>Derives the key pair of an epoch from the vault data key (<c>EpochSeed</c> and <c>EpochEcSeed</c>).</summary>
    /// <param name="vdk">The vault data key.</param>
    /// <param name="vaultId">The vault ID.</param>
    /// <param name="epoch">The epoch.</param>
    /// <returns>The key pair.</returns>
    public static EpochKeyPair Derive(ReadOnlySpan<byte> vdk, Id16 vaultId, uint epoch)
    {
        using var mlDsaSeed = KeyDerivation.EpochSeed(vdk, vaultId, epoch);
        using var ecSeed = KeyDerivation.EpochEcSeed(vdk, vaultId, epoch);
        return FromSeeds(mlDsaSeed.Span, ecSeed.Span);
    }

    /// <summary>
    /// Verifies a composite epoch signature: both the ML-DSA-65 part and the ECDSA P-384 part must verify. The P-384 point is
    /// validated first. Any malformed input yields false; this method does not throw.
    /// </summary>
    /// <param name="publicKey">The 2,049-byte composite public key.</param>
    /// <param name="message">The signed message.</param>
    /// <param name="signature">The 3,405-byte composite signature.</param>
    /// <returns>True if both parts of the signature are valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != FormatLimits.EpochVerifyKeyLength || signature.Length != FormatLimits.EpochSignatureLength)
        {
            return false;
        }

        var ecdsaValid = EcdsaP384.Verify(publicKey[MlDsa65.PublicKeyLength..], message, signature[MlDsa65.SignatureLength..]);
        var mlDsaValid = MlDsa65.Verify(publicKey[..MlDsa65.PublicKeyLength], message, signature[..MlDsa65.SignatureLength]);
        return ecdsaValid && mlDsaValid;
    }

    /// <summary>Runs an action on a pinned copy of a private key and wipes the copy afterwards, also when the action throws.</summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="key">The private key.</param>
    /// <param name="action">The action; it must not keep the array, unless wiping the kept array is intended.</param>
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

    /// <summary>Signs a message: hedged ML-DSA-65 with randomness from <paramref name="random"/>, and ECDSA P-384 with an RFC 6979 nonce.</summary>
    /// <param name="message">The message.</param>
    /// <param name="random">The random source of the hedged ML-DSA-65 signature.</param>
    /// <returns>The 3,405-byte composite signature.</returns>
    /// <exception cref="ObjectDisposedException">The key pair was disposed.</exception>
    public byte[] Sign(ReadOnlySpan<byte> message, IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(random);
        var secureRandom = random.AsSecureRandom();
        return SignWith(message, (key, m) => MlDsa65.Sign(key, m, secureRandom));
    }

    /// <summary>
    /// Signs a message with deterministic ML-DSA-65 and RFC 6979 ECDSA P-384, so that the bytes are reproducible. Only published
    /// test vectors use this; writers sign with <see cref="Sign"/>.
    /// </summary>
    /// <param name="message">The message.</param>
    /// <returns>The 3,405-byte composite signature.</returns>
    /// <exception cref="ObjectDisposedException">The key pair was disposed.</exception>
    internal byte[] SignDeterministic(ReadOnlySpan<byte> message) => SignWith(message, static (key, m) => MlDsa65.SignDeterministic(key, m));

    /// <summary>Wipes both seeds.</summary>
    public void Dispose()
    {
        _mlDsaSeed.Dispose();
        _ecSeed.Dispose();
    }

    private byte[] SignWith(ReadOnlySpan<byte> message, Func<MLDsaPrivateKeyParameters, byte[], byte[]> signMlDsa)
    {
        var messageCopy = message.ToArray();
        var mlDsaKey = MlDsa65.FromSeed(_mlDsaSeed.Span);
        BigInteger d = EcdsaP384.ScalarFromSeed(_ecSeed.Span);
        var signature = new byte[FormatLimits.EpochSignatureLength];
        signMlDsa(mlDsaKey, messageCopy).CopyTo(signature, 0);
        EcdsaP384.Sign(d, messageCopy).CopyTo(signature, MlDsa65.SignatureLength);
        return signature;
    }
}
