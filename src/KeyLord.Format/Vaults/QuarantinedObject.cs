// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects;

/// <summary>An object that is kept in the file but not used, because it failed a check.</summary>
/// <param name="ObjectId">The object identifier.</param>
/// <param name="ChangeId">The change identifier.</param>
/// <param name="Reason">Why the object was quarantined.</param>
/// <param name="AuthenticationPassed">Whether the object authenticated before it failed a later check.</param>
public sealed record QuarantinedObject(Id16 ObjectId, Id16 ChangeId, QuarantineReason Reason, bool AuthenticationPassed)
{
    /// <summary>Gets the sealed bytes of the object, which a save copies unchanged.</summary>
    internal SealedObject Sealed { get; init; } = null!;
}

/// <summary>Why an object was quarantined.</summary>
public enum QuarantineReason
{
    /// <summary>The object's digest matched the manifest, but its authentication tag did not verify.</summary>
    AuthenticationFailed,

    /// <summary>The plaintext or the body could not be decoded.</summary>
    MalformedPlaintext,

    /// <summary>The Kind is not a positive number.</summary>
    InvalidKind,

    /// <summary>The Lamport value is out of range.</summary>
    InvalidLamport,

    /// <summary>The object identifier lacks the version-4 bits, or is not the derived identifier its Kind requires.</summary>
    InvalidObjectId,

    /// <summary>
    /// The <c>Counter</c> of a device state is outside 0 to 2^62, or more than 2^20 above the highest counter recorded for that
    /// device (<see cref="LockedVault.RecordedDeviceCounter"/>).
    /// </summary>
    InvalidCounter,
}
