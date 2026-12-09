// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

using Org.BouncyCastle.Crypto.Prng;

/// <summary>Adapts an <see cref="IRandomSource"/> to BouncyCastle's <see cref="IRandomGenerator"/>.</summary>
/// <remarks>Every byte comes from the wrapped source. Seed material is ignored, so the output is exactly the source's stream.</remarks>
internal sealed class RandomSourceGenerator : IRandomGenerator
{
    private readonly IRandomSource _source;

    /// <summary>Initializes a new instance of the <see cref="RandomSourceGenerator"/> class.</summary>
    /// <param name="source">The random source.</param>
    public RandomSourceGenerator(IRandomSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        _source = source;
    }

    /// <summary>Ignores the seed material.</summary>
    /// <param name="seed">The seed material.</param>
    public void AddSeedMaterial(byte[] seed)
    {
    }

    /// <summary>Ignores the seed material.</summary>
    /// <param name="seed">The seed material.</param>
    public void AddSeedMaterial(ReadOnlySpan<byte> seed)
    {
    }

    /// <summary>Ignores the seed material.</summary>
    /// <param name="seed">The seed material.</param>
    public void AddSeedMaterial(long seed)
    {
    }

    /// <summary>Fills the array with bytes from the source.</summary>
    /// <param name="bytes">The array to fill.</param>
    public void NextBytes(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        _source.Fill(bytes);
    }

    /// <summary>Fills a range of the array with bytes from the source.</summary>
    /// <param name="bytes">The array.</param>
    /// <param name="start">The first index to fill.</param>
    /// <param name="len">The number of bytes to fill.</param>
    public void NextBytes(byte[] bytes, int start, int len)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        _source.Fill(bytes.AsSpan(start, len));
    }

    /// <summary>Fills the span with bytes from the source.</summary>
    /// <param name="bytes">The span to fill.</param>
    public void NextBytes(Span<byte> bytes) => _source.Fill(bytes);
}
