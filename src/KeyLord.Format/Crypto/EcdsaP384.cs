// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Multiplier;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>The ECDSA P-384 half of a composite epoch signature: SHA-384, RFC 6979 nonces, IEEE P1363 (r || s) encoding.</summary>
/// <remarks>
/// The private scalar is a BouncyCastle <see cref="BigInteger"/>, which is immutable and cannot be wiped
/// (the same residual as BouncyCastle's Argon2 buffers). The seed copy handed to BouncyCastle is pinned and wiped.
/// </remarks>
internal static class EcdsaP384
{
    /// <summary>The length of the seed from which the private scalar is derived.</summary>
    public const int SeedLength = 64;

    /// <summary>The length of the private scalar and of each signature component.</summary>
    public const int ScalarLength = 48;

    /// <summary>The length of a SEC1 uncompressed public point (<c>0x04</c> || X || Y).</summary>
    public const int PointLength = 97;

    /// <summary>The length of a signature in IEEE P1363 form (r || s).</summary>
    public const int SignatureLength = 96;

    private const byte UncompressedPrefix = 0x04;

    private static readonly X9ECParameters Curve = NistNamedCurves.GetByName("P-384");
    private static readonly ECDomainParameters Domain = new(Curve);
    private static readonly BigInteger OrderMinusOne = Curve.N.Subtract(BigInteger.One);

    /// <summary>Computes the private scalar d = (OS2IP(seed) mod (n - 1)) + 1. OS2IP is big-endian.</summary>
    /// <param name="seed64">The 64-byte seed.</param>
    /// <returns>The scalar, in [1, n - 1].</returns>
    public static BigInteger ScalarFromSeed(ReadOnlySpan<byte> seed64)
    {
        if (seed64.Length != SeedLength)
        {
            throw new ArgumentException("A P-384 seed is exactly 64 bytes.", nameof(seed64));
        }

        return EpochKeyPair.WithPrivateKeyCopy(seed64, static copy => new BigInteger(1, copy).Mod(OrderMinusOne).Add(BigInteger.One));
    }

    /// <summary>Computes the public point d*G.</summary>
    /// <param name="d">The private scalar.</param>
    /// <returns>The 97-byte SEC1 uncompressed point.</returns>
    public static byte[] PublicPoint(BigInteger d)
    {
        CheckScalar(d);

        // The fixed-point comb is BouncyCastle's base-point multiplier (as in its key generator and signer); it allocates far
        // less per call than the general multiplier.
        return new FixedPointCombMultiplier().Multiply(Curve.G, d).Normalize().GetEncoded(false);
    }

    /// <summary>Signs SHA-384 of a message with a deterministic nonce (RFC 6979).</summary>
    /// <param name="d">The private scalar.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 96-byte signature (r || s).</returns>
    public static byte[] Sign(BigInteger d, ReadOnlySpan<byte> message)
    {
        CheckScalar(d);
        var signer = NewSigner();
        signer.Init(true, new ECPrivateKeyParameters(d, Domain));
        var messageCopy = message.ToArray();
        signer.BlockUpdate(messageCopy, 0, messageCopy.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Verifies a signature. The point must be a 97-byte uncompressed encoding of a point on the curve, not at infinity.
    /// Any malformed input yields false; this method does not throw.
    /// </summary>
    /// <param name="point97">The SEC1 uncompressed public point.</param>
    /// <param name="message">The signed message.</param>
    /// <param name="signature96">The 96-byte signature (r || s).</param>
    /// <returns>True if the signature is valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> point97, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature96)
    {
        if (point97.Length != PointLength || point97[0] != UncompressedPrefix || signature96.Length != SignatureLength)
        {
            return false;
        }

        try
        {
            var point = Curve.Curve.DecodePoint(point97.ToArray());
            if (point.IsInfinity || !point.IsValid())
            {
                return false;
            }

            var verifier = NewSigner();
            verifier.Init(false, new ECPublicKeyParameters(point, Domain));
            var messageCopy = message.ToArray();
            verifier.BlockUpdate(messageCopy, 0, messageCopy.Length);
            return verifier.VerifySignature(signature96.ToArray());
        }
#pragma warning disable CA1031 // Verification must never throw: every failure is "not valid".
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    private static DsaDigestSigner NewSigner() =>
        new(new ECDsaSigner(new HMacDsaKCalculator(new Sha384Digest())), new Sha384Digest(), PlainDsaEncoding.Instance);

    private static void CheckScalar(BigInteger d)
    {
        ArgumentNullException.ThrowIfNull(d);
        if (d.SignValue <= 0 || d.CompareTo(Curve.N) >= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(d), "The scalar must be in [1, n - 1].");
        }
    }
}
