// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Tlv;

/// <summary>The body of the epoch-recipients object, which carries the identity material of the key slots.</summary>
/// <param name="CoreDigest">The digest of the core of the epoch; 32 bytes.</param>
/// <param name="Recipients">One entry per slot; the writer sorts them by slot identifier, the reader accepts any order.</param>
public sealed record EpochRecipientsBody(ReadOnlyMemory<byte> CoreDigest, IReadOnlyList<RecipientEntry> Recipients) : IObjectBody
{
    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.EpochRecipients"/>.</summary>
    public ObjectKind Kind => ObjectKind.EpochRecipients;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}

/// <summary>The entry of one slot. At most one of the certificate, public key and PGP key is present.</summary>
/// <param name="SlotId">The slot.</param>
/// <param name="Label">An untrusted label.</param>
/// <param name="Certificate">The DER certificate of an X.509 slot.</param>
/// <param name="PublicKey">The DER public key of a device-key slot.</param>
/// <param name="DeviceCreated">When the device key was created.</param>
/// <param name="PgpPublicKey">The minimized public key of an OpenPGP slot.</param>
public sealed record RecipientEntry(
    Id16 SlotId,
    string? Label = null,
    ReadOnlyMemory<byte>? Certificate = null,
    ReadOnlyMemory<byte>? PublicKey = null,
    VaultTimestamp? DeviceCreated = null,
    ReadOnlyMemory<byte>? PgpPublicKey = null)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("SlotId = ").Append(SlotId).Append(", LabelLength = ").Append(Label?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the slot type that the present key material implies: 1 for none, 2, 3 or 4 for a certificate, public key or PGP key.</summary>
    public long ImpliedSlotType =>
        Certificate is not null ? SlotTypes.X509
        : PublicKey is not null ? SlotTypes.DeviceKey
        : PgpPublicKey is not null ? SlotTypes.OpenPgp
        : SlotTypes.Passphrase;

    /// <summary>Gets the entry elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
