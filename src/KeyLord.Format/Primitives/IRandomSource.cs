// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

/// <summary>A source of random bytes.</summary>
internal interface IRandomSource
{
    /// <summary>Fills <paramref name="destination"/> with random bytes.</summary>
    /// <param name="destination">The buffer to fill.</param>
    void Fill(Span<byte> destination);

    /// <summary>Wraps this source for BouncyCastle, so that its signers and encapsulators draw from it.</summary>
    /// <returns>A <see cref="SecureRandom"/> whose bytes are exactly this source's stream.</returns>
    SecureRandom AsSecureRandom() => new(new RandomSourceGenerator(this));
}

/// <summary>The cryptographic random generator of the operating system.</summary>
internal sealed class SystemRandomSource : IRandomSource
{
    /// <inheritdoc/>
    public void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);

    /// <summary>Returns BouncyCastle's wrapper of the operating system generator (spec section 11.4).</summary>
    /// <returns>A new <see cref="SecureRandom"/> over <see cref="CryptoApiRandomGenerator"/>.</returns>
#pragma warning disable CA2000 // SecureRandom keeps the generator for its whole lifetime and is not disposable itself.
    public SecureRandom AsSecureRandom() => new(new CryptoApiRandomGenerator());
#pragma warning restore CA2000
}

/// <summary>The ambient services (randomness and time) used while reading and writing a vault.</summary>
/// <param name="Random">The random source.</param>
/// <param name="Time">The clock.</param>
internal sealed record VaultContext(IRandomSource Random, TimeProvider Time)
{
    /// <summary>Gets the context that uses the system random generator and the system clock.</summary>
    public static VaultContext Default { get; } = new VaultContext(new SystemRandomSource(), TimeProvider.System);
}
