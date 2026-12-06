// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using System.Security.Cryptography;

/// <summary>A source of random bytes.</summary>
internal interface IRandomSource
{
    /// <summary>Fills <paramref name="destination"/> with random bytes.</summary>
    /// <param name="destination">The buffer to fill.</param>
    void Fill(Span<byte> destination);
}

/// <summary>The cryptographic random generator of the operating system.</summary>
internal sealed class SystemRandomSource : IRandomSource
{
    /// <inheritdoc/>
    public void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);
}

/// <summary>The ambient services (randomness and time) used while reading and writing a vault.</summary>
/// <param name="Random">The random source.</param>
/// <param name="Time">The clock.</param>
internal sealed record VaultContext(IRandomSource Random, TimeProvider Time)
{
    /// <summary>Gets the context that uses the system random generator and the system clock.</summary>
    public static VaultContext Default { get; } = new VaultContext(new SystemRandomSource(), TimeProvider.System);
}
