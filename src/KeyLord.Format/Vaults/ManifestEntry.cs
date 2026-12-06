// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

/// <summary>One object listed in a manifest. Entries are regenerated on every save, so unknown elements inside an entry are not preserved.</summary>
/// <param name="ObjectId">The identifier of the object; never all zero.</param>
/// <param name="ChangeId">The change identifier of the listed version.</param>
/// <param name="SealedDigest">SHA-256 of the complete sealed object, 32 bytes.</param>
public sealed record ManifestEntry(Id16 ObjectId, Id16 ChangeId, ReadOnlyMemory<byte> SealedDigest);
