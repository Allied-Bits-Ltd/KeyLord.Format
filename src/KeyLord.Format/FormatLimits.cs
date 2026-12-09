// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format;

/// <summary>The size and count limits of the vault file format.</summary>
public static class FormatLimits
{
    /// <summary>Maximum key block length in bytes (8 MiB).</summary>
    public const int MaxKeyBlockLength = 8_388_608;

    /// <summary>Maximum number of key slots.</summary>
    public const int MaxSlots = 32;

    /// <summary>Maximum number of links in the key block.</summary>
    public const int MaxLinks = 1_024;

    /// <summary>
    /// Length of an <c>EpochVerifyKey</c> in bytes: the ML-DSA-65 public key (1,952 bytes) followed by the P-384 public point,
    /// SEC1 uncompressed (97 bytes).
    /// </summary>
    public const int EpochVerifyKeyLength = 2_049;

    /// <summary>
    /// Length of an epoch signature (a <c>LinkSignature</c>) in bytes: the ML-DSA-65 signature (3,309 bytes) followed by the
    /// ECDSA P-384 signature in IEEE P1363 form (96 bytes).
    /// </summary>
    public const int EpochSignatureLength = 3_405;

    /// <summary>The highest epoch a vault can reach; a vault at this epoch cannot take another protection change and must be re-founded.</summary>
    public const int EpochCap = 1_024;

    /// <summary>The epoch from which writers warn and apps show the vault as near the epoch cap.</summary>
    public const int EpochCapWarning = 950;

    /// <summary>Maximum number of objects in a vault.</summary>
    public const int MaxObjects = 500_000;

    /// <summary>Maximum sealed object length in bytes (the manifest excepted).</summary>
    public const int MaxSealedObjectLength = 4_194_388;

    /// <summary>Maximum object plaintext length in bytes.</summary>
    public const int MaxObjectPlaintextLength = 4_194_304;

    /// <summary>Maximum manifest plaintext length in bytes.</summary>
    public const int MaxManifestPlaintextLength = 67_108_864;

    /// <summary>Maximum file length in bytes.</summary>
    public const long MaxFileLength = 4_294_967_296L;

    /// <summary>Maximum length of a string value in bytes, Notes excepted.</summary>
    public const int MaxStringLength = 65_536;

    /// <summary>Maximum length of a Notes value in bytes.</summary>
    public const int MaxNotesLength = 1_048_576;

    /// <summary>Maximum length of a binary field value in bytes.</summary>
    public const int MaxBinaryLength = 65_536;

    /// <summary>Maximum number of entries in the key-change log of a record.</summary>
    public const int MaxKeyChanges = 64;

    /// <summary>Maximum number of parts in a group.</summary>
    public const int MaxGroupParts = 16;

    /// <summary>Maximum length of a group's value in bytes (256 KiB).</summary>
    public const int MaxGroupLength = 262_144;

    /// <summary>Maximum length of a certificate value in bytes.</summary>
    public const int MaxCertificateLength = 65_536;

    /// <summary>Maximum length of a PGP public key value in bytes.</summary>
    public const int MaxPgpPublicKeyLength = 262_144;

    /// <summary>Maximum length of a PGP message value in bytes.</summary>
    public const int MaxPgpMessageLength = 16_384;

    /// <summary>Size of an attachment chunk in bytes.</summary>
    public const int ChunkSize = 1_047_552;

    /// <summary>Maximum attachment size in bytes.</summary>
    public const long MaxAttachmentSize = 268_435_456L;

    /// <summary>Maximum number of fields in a record.</summary>
    public const int MaxFieldsPerRecord = 256;

    /// <summary>Maximum number of fields in a history item.</summary>
    public const int MaxFieldsPerHistoryItem = 32;

    /// <summary>Maximum number of history items in a record.</summary>
    public const int MaxHistoryItems = 1_000;

    /// <summary>Maximum number of unknown bytes preserved per object.</summary>
    public const int MaxUnknownBytesPerObject = 65_536;

    /// <summary>Maximum container nesting depth.</summary>
    public const int MaxDepth = 8;

    /// <summary>Maximum folder depth.</summary>
    public const int MaxFolderDepth = 64;

    /// <summary>Maximum number of ancestors in a change record.</summary>
    public const int MaxAncestors = 32;

    /// <summary>Maximum number of introduced pairs.</summary>
    public const int MaxIntroducedPairs = 2_048;

    /// <summary>Maximum Lamport clock value.</summary>
    public const long MaxLamport = 4_611_686_018_427_387_904L;

    /// <summary>Maximum <c>Counter</c> of a device state.</summary>
    public const long MaxDeviceCounter = 4_611_686_018_427_387_904L;

    /// <summary>The largest amount by which a device state's <c>Counter</c> may exceed the highest one recorded for that device.</summary>
    public const long MaxDeviceCounterJump = 1_048_576;

    /// <summary>Maximum epoch number.</summary>
    public const long MaxEpoch = 4_294_967_295L;

    /// <summary>
    /// Maximum total encoded length (headers included) of the ignorable elements anywhere in the key block, known or not; a nested one counts with its outermost element.
    /// </summary>
    public const int MaxKeyBlockIgnorableBytes = 65_536;

    /// <summary>The highest <c>format_minor</c> value this reader knows.</summary>
    public const int KnownFormatMinor = 0;
}
