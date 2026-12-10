// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Text;

/// <summary>The application and device that write a vault.</summary>
/// <param name="DeviceId">The identifier of the writing device; a random version-4 UUID that the device keeps.</param>
/// <param name="WriterName">The name of the writing application, stored in the manifest.</param>
/// <param name="WriterVersion">The application and catalog version, stored in every object it writes; at most 128 bytes in UTF-8.</param>
/// <param name="DeviceLabel">An optional label for the device, stored unverified in its device state.</param>
public sealed record WriterIdentity(Id16 DeviceId, string WriterName, string WriterVersion, string? DeviceLabel = null)
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("DeviceId = ").Append(DeviceId).Append(", DeviceLabelLength = ").Append(DeviceLabel?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>The longest <see cref="WriterVersion"/> in UTF-8 bytes.</summary>
    public const int MaxWriterVersionLength = 128;

    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>Checks the identity before anything is written.</summary>
    /// <exception cref="ArgumentException">A value is not allowed.</exception>
    internal void Validate()
    {
        if (!DeviceId.IsUuidV4)
        {
            throw new ArgumentException("The device identifier must be a version-4 UUID.", nameof(DeviceId));
        }

        ArgumentNullException.ThrowIfNull(WriterName, nameof(WriterName));
        ArgumentNullException.ThrowIfNull(WriterVersion, nameof(WriterVersion));
        NewVaultSpec.CheckString(WriterName, nameof(WriterName));
        NewVaultSpec.CheckString(DeviceLabel, nameof(DeviceLabel));
        int versionLength;
        try
        {
            versionLength = StrictUtf8.GetByteCount(WriterVersion);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException("The writer version is not valid Unicode.", nameof(WriterVersion));
        }

        if (versionLength > MaxWriterVersionLength)
        {
            throw new ArgumentException("The writer version is longer than 128 bytes in UTF-8.", nameof(WriterVersion));
        }
    }
}
