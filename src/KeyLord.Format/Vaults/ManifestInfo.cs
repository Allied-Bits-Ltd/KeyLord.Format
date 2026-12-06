// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>The vault-level information in a manifest.</summary>
/// <param name="Revision">The revision number; informational. A merged save writes the maximum plus one.</param>
/// <param name="SavedAt">When the manifest was written; informational.</param>
/// <param name="Writer">The application that wrote the manifest.</param>
/// <param name="WriterDeviceId">The device that wrote the manifest; unverified.</param>
/// <param name="VaultName">The optional name of the vault.</param>
public sealed record ManifestInfo(long Revision, VaultTimestamp SavedAt, string Writer, Id16 WriterDeviceId, string? VaultName);
