// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

/// <summary>Computes and creates the padding element that hides the true size of a plaintext.</summary>
public static class Padding
{
    /// <summary>The tag of the padding element.</summary>
    public const ushort Tag = 0xFFFF;

    private const int BucketStep = 256;
    private const int LargestStepBucket = 4096;

    /// <summary>Returns the padded plaintext length: the smallest bucket that holds the unpadded length plus a padding header.</summary>
    /// <param name="unpaddedLength">The encoded length of everything except the padding.</param>
    /// <param name="maxPlaintextLength">The largest permitted plaintext length.</param>
    /// <returns>The target length.</returns>
    /// <exception cref="ArgumentException">The object is too large to be padded within the limit.</exception>
    public static int TargetLength(int unpaddedLength, int maxPlaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(unpaddedLength);
        var needed = (long)unpaddedLength + TlvHeader.Size;
        if (needed > maxPlaintextLength)
        {
            throw new ArgumentException("The object is too large.", nameof(unpaddedLength));
        }

        if (needed <= LargestStepBucket)
        {
            return (int)((needed + BucketStep - 1) / BucketStep * BucketStep);
        }

        long bucket = LargestStepBucket;
        while (bucket < needed)
        {
            bucket <<= 1;
        }

        return (int)Math.Min(bucket, maxPlaintextLength);
    }

    /// <summary>Creates the padding element that brings a plaintext to its target length.</summary>
    /// <param name="unpaddedLength">The encoded length of everything except the padding.</param>
    /// <param name="maxPlaintextLength">The largest permitted plaintext length.</param>
    /// <returns>A bytes element of zeros.</returns>
    /// <exception cref="ArgumentException">The object is too large to be padded within the limit.</exception>
    public static TlvElement Create(int unpaddedLength, int maxPlaintextLength)
    {
        var target = TargetLength(unpaddedLength, maxPlaintextLength);
        return TlvElement.OfBytes(Tag, new byte[target - unpaddedLength - TlvHeader.Size]);
    }

    /// <summary>Checks that a padding element is a bytes element made only of zeros.</summary>
    /// <param name="padding">The element.</param>
    /// <exception cref="VaultFormatException">The padding is not zero bytes.</exception>
    public static void Verify(TlvElement padding)
    {
        ArgumentNullException.ThrowIfNull(padding);
        if (padding.Type != TlvType.Bytes)
        {
            throw new VaultFormatException(FormatError.Corrupt, "Padding is not a bytes element.");
        }

        foreach (var b in padding.Value.Span)
        {
            if (b != 0)
            {
                throw new VaultFormatException(FormatError.Corrupt, "Padding is not zero.");
            }
        }
    }
}
