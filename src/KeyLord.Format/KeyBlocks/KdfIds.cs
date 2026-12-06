// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.KeyBlocks;

/// <summary>The key derivation function identifiers of a passphrase slot.</summary>
public static class KdfIds
{
    /// <summary>Reserved for PBKDF2-HMAC-SHA256; not implemented.</summary>
    public const long Pbkdf2Reserved = 1;

    /// <summary>Argon2id version 1.3.</summary>
    public const long Argon2id = 2;
}
