// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using KeyLord.Format.Objects.Bodies;

/// <summary>A valid version of a deleted-set shard that a device holds outside the file.</summary>
/// <param name="ChangeId">The change identifier of that version.</param>
/// <param name="Entries">Its entries. Entries that belong to another shard are ignored.</param>
public sealed record HeldShardVersion(Id16 ChangeId, IReadOnlyList<DeletedEntry> Entries);
