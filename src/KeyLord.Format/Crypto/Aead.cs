// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Crypto;

using System.Security.Cryptography;

/// <summary>AES-256-GCM with a 16-byte tag and a 12-byte nonce.</summary>
internal static class Aead
{
    /// <summary>The length of the authentication tag in bytes.</summary>
    internal const int TagLength = 16;

    /// <summary>Encrypts and authenticates.</summary>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="nonce12">The 12-byte nonce.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <param name="aad">The associated data.</param>
    /// <param name="ciphertextThenTag">Receives the ciphertext followed by the tag; exactly <c>plaintext.Length + 16</c> bytes.</param>
    internal static void Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> ciphertextThenTag)
    {
        if (ciphertextThenTag.Length != plaintext.Length + TagLength)
        {
            throw new ArgumentException("The output must hold the plaintext plus a 16-byte tag.", nameof(ciphertextThenTag));
        }

        using var gcm = new AesGcm(key, TagLength);
        gcm.Encrypt(nonce12, plaintext, ciphertextThenTag[..plaintext.Length], ciphertextThenTag[plaintext.Length..], aad);
    }

    /// <summary>Verifies and decrypts. On failure the plaintext buffer is zeroed.</summary>
    /// <param name="key">The 32-byte key.</param>
    /// <param name="nonce12">The 12-byte nonce.</param>
    /// <param name="ciphertextThenTag">The ciphertext followed by the tag.</param>
    /// <param name="aad">The associated data.</param>
    /// <param name="plaintext">Receives the plaintext; exactly <c>ciphertextThenTag.Length - 16</c> bytes.</param>
    /// <returns>True if the tag is valid.</returns>
    internal static bool TryOpen(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce12, ReadOnlySpan<byte> ciphertextThenTag, ReadOnlySpan<byte> aad, Span<byte> plaintext)
    {
        if (ciphertextThenTag.Length < TagLength)
        {
            return false;
        }

        var cipherLength = ciphertextThenTag.Length - TagLength;
        if (plaintext.Length != cipherLength)
        {
            throw new ArgumentException("The output must be exactly the ciphertext length.", nameof(plaintext));
        }

        using var gcm = new AesGcm(key, TagLength);
        try
        {
            gcm.Decrypt(nonce12, ciphertextThenTag[..cipherLength], ciphertextThenTag[cipherLength..], plaintext, aad);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }
    }
}
