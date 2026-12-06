// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using KdfParameters = KeyLord.Format.KeyBlocks.KdfParameters;

/// <summary>Derives a slot secret from passphrase key material.</summary>
/// <param name="password">The passphrase key material.</param>
/// <param name="salt">The salt.</param>
/// <param name="p">The cost parameters.</param>
/// <param name="tagLength">The output length in bytes.</param>
/// <returns>The derived secret. The caller disposes it.</returns>
internal delegate SecretBuffer KdfFunction(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength);

/// <summary>Argon2id version 1.3 without a secret and without associated data.</summary>
internal static class Argon2id
{
    /// <summary>Computes Argon2id of the password.</summary>
    /// <param name="password">The passphrase key material.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="p">The cost parameters; they must be within the reader bounds.</param>
    /// <param name="tagLength">The output length in bytes.</param>
    /// <returns>The tag in a pinned buffer. The caller disposes it.</returns>
    internal static SecretBuffer Derive(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
    {
        ArgumentNullException.ThrowIfNull(p);
        if (!p.IsWithinReaderBounds)
        {
            throw new ArgumentOutOfRangeException(nameof(p), "The cost parameters are outside the supported bounds.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(tagLength, 4);

        // BouncyCastle takes arrays. The password copy and the output are pinned and wiped by us. The generator's
        // internal memory blocks are managed by BouncyCastle, which clears them when it finishes; they are not
        // under our control and are not guaranteed to be wiped from every copy the runtime may have made.
        var passwordCopy = GC.AllocateArray<byte>(password.Length, pinned: true);
        var output = SecretBuffer.Allocate(tagLength);
        Argon2Parameters? parameters = null;
        var succeeded = false;
        try
        {
            password.CopyTo(passwordCopy);
            parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithSalt(salt.ToArray())
                .WithIterations((int)p.Iterations)
                .WithMemoryAsKB((int)p.MemoryKiB)
                .WithParallelism((int)p.Parallelism)
                .Build();
            var generator = new Argon2BytesGenerator();
            generator.Init(parameters);
            var result = GC.AllocateArray<byte>(tagLength, pinned: true);
            try
            {
                generator.GenerateBytes(passwordCopy, result);
                result.CopyTo(output.Span);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(result);
            }

            succeeded = true;
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordCopy);
            parameters?.Clear();
            if (!succeeded)
            {
                output.Dispose();
            }
        }
    }
}
