// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

/// <summary>The ML-DSA-65 half of a composite epoch signature (FIPS 204, pure ML-DSA with the context string of the format).</summary>
/// <remarks>
/// <see cref="MLDsaPrivateKeyParameters"/> keeps the expanded private key in arrays of its own,
/// which this code cannot wipe (the same residual as BouncyCastle's Argon2 buffers). The seed copy handed to BouncyCastle is pinned and wiped;
/// BouncyCastle 2.7.0 keeps a reference to that array, so <see cref="MLDsaPrivateKeyParameters.GetSeed"/> of a key made here returns zeros.
/// Signing uses only the expanded key, which BouncyCastle computes when the key is made.
/// <para>
/// Never export these keys through <see cref="MLDsaPrivateKeyParameters.GetSeed"/>, a PKCS#8 encoding
/// (<c>PrivateKeyInfoFactory</c>) or any other seed-based encoding: the key's preferred format is seed-only, so such an
/// export emits a zero seed, and importing it again gives a different key whose signatures do not verify. Derive the key
/// again from its seed instead.
/// </para>
/// </remarks>
internal static class MlDsa65
{
    /// <summary>The length of the FIPS 204 KeyGen seed.</summary>
    public const int SeedLength = 32;

    /// <summary>The length of an encoded ML-DSA-65 public key.</summary>
    public const int PublicKeyLength = 1952;

    /// <summary>The length of an ML-DSA-65 signature.</summary>
    public const int SignatureLength = 3309;

    /// <summary>Gets the context string of every epoch signature, <c>"KeyLord v4 epoch link"</c> (ASCII).</summary>
    public static ReadOnlySpan<byte> Context => "KeyLord v4 epoch link"u8;

    /// <summary>Creates the private key from a 32-byte seed (FIPS 204 KeyGen).</summary>
    /// <param name="seed32">The seed.</param>
    /// <returns>The private key; its public key is available through <see cref="MLDsaPrivateKeyParameters.GetPublicKeyEncoded"/>.</returns>
    public static MLDsaPrivateKeyParameters FromSeed(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != SeedLength)
        {
            throw new ArgumentException("An ML-DSA-65 seed is exactly 32 bytes.", nameof(seed32));
        }

        // BouncyCastle keeps a reference to the copy, and wiping the copy afterwards also wipes that reference. This is
        // intentional: do not hand BouncyCastle a clone, which would leave an unwiped seed alive for the key's lifetime.
        return EpochKeyPair.WithPrivateKeyCopy(seed32, static copy => MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, copy));
    }

    /// <summary>Signs a message, hedged, with the context string <see cref="Context"/>. This is what writers use.</summary>
    /// <param name="key">The private key.</param>
    /// <param name="message">The message.</param>
    /// <param name="random">The random source of the hedged signature.</param>
    /// <returns>The 3,309-byte signature.</returns>
    public static byte[] Sign(MLDsaPrivateKeyParameters key, ReadOnlySpan<byte> message, SecureRandom random)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(random);
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(true, new ParametersWithContext(new ParametersWithRandom(key, random), Context.ToArray()));
        return Generate(signer, message);
    }

    /// <summary>
    /// Signs a message deterministically, with the context string <see cref="Context"/>. Only reproducible test vectors
    /// use this; writers sign hedged with <see cref="Sign"/>.
    /// </summary>
    /// <param name="key">The private key.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 3,309-byte signature.</returns>
    public static byte[] SignDeterministic(MLDsaPrivateKeyParameters key, ReadOnlySpan<byte> message)
    {
        ArgumentNullException.ThrowIfNull(key);
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        signer.Init(true, new ParametersWithContext(key, Context.ToArray()));
        return Generate(signer, message);
    }

    /// <summary>Verifies a signature made with the context string <see cref="Context"/>. Any malformed input yields false; this method does not throw.</summary>
    /// <param name="publicKey">The 1,952-byte public key.</param>
    /// <param name="message">The signed message.</param>
    /// <param name="signature">The 3,309-byte signature.</param>
    /// <returns>True if the signature is valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PublicKeyLength || signature.Length != SignatureLength)
        {
            return false;
        }

        try
        {
            var key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKey.ToArray());
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
            verifier.Init(false, new ParametersWithContext(key, Context.ToArray()));
            var messageCopy = message.ToArray();
            verifier.BlockUpdate(messageCopy, 0, messageCopy.Length);
            return verifier.VerifySignature(signature.ToArray());
        }
#pragma warning disable CA1031 // Verification must never throw: every failure is "not valid".
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    private static byte[] Generate(MLDsaSigner signer, ReadOnlySpan<byte> message)
    {
        var messageCopy = message.ToArray();
        signer.BlockUpdate(messageCopy, 0, messageCopy.Length);
        return signer.GenerateSignature();
    }
}
