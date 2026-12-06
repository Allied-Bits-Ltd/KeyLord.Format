// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of a device-state object, which one device writes about itself.</summary>
/// <param name="Counter">Grows by one on every save of the device.</param>
/// <param name="Epoch">The epoch at save time.</param>
/// <param name="HeadsDigest">SHA-256 over the sorted (object, head change) pairs of all objects except device states; 32 bytes.</param>
/// <param name="ObjectCount">The number of objects the device held, excluding the manifest and device states.</param>
/// <param name="SavedAt">When the device saved; unverified.</param>
/// <param name="Merged">For every other device, the highest counter of its state that this device had merged; the writer sorts the entries by device identifier.</param>
/// <param name="Introduced">The changes this save introduced, excluding device states; kept in the order of the writer.</param>
/// <param name="IntroducedTruncated">True if the save introduced more pairs than <paramref name="Introduced"/> lists.</param>
/// <param name="DeviceLabel">A free-text label of the device; unverified.</param>
public sealed record DeviceStateBody(
    long Counter,
    long Epoch,
    ReadOnlyMemory<byte> HeadsDigest,
    long ObjectCount,
    VaultTimestamp SavedAt,
    IReadOnlyList<MergedEntry> Merged,
    IReadOnlyList<IntroducedPair> Introduced,
    bool IntroducedTruncated,
    string? DeviceLabel) : IObjectBody
{
    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.DeviceState"/>.</summary>
    public ObjectKind Kind => ObjectKind.DeviceState;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>The highest counter of another device's state that a device had merged.</summary>
/// <param name="DeviceId">The other device.</param>
/// <param name="Counter">The counter.</param>
public sealed record MergedEntry(Id16 DeviceId, long Counter)
{
    /// <summary>Gets the entry elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>An object and the change of it that a save introduced.</summary>
/// <param name="Object">The object.</param>
/// <param name="Change">The change.</param>
public sealed record IntroducedPair(Id16 Object, Id16 Change)
{
    /// <summary>Gets the pair elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
