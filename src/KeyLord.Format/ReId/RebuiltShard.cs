// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.ReId;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>A deleted-set shard of the new epoch, rebuilt deterministically from the mapped entries of the old shards.</summary>
/// <param name="Shard">The shard number, the first byte of the mapped identifiers it holds.</param>
/// <param name="Body">The body: the mapped entries sorted by object identifier, with no unknown elements.</param>
/// <param name="ChangeId">The deterministic change identifier.</param>
/// <param name="Lamport">The Lamport value.</param>
/// <param name="ChangedAt">The time stamp.</param>
/// <param name="Ancestors">The mapped change identifiers of the inputs, newest first, at most 32.</param>
internal sealed record RebuiltShard(byte Shard, DeletedSetShardBody Body, Id16 ChangeId, long Lamport, VaultTimestamp ChangedAt, IReadOnlyList<Id16> Ancestors)
{
    /// <summary>
    /// Gets the closed header the change identifier covers, and which must be sealed unchanged: exactly <c>Kind</c>,
    /// <c>Lamport</c>, the nil <c>DeviceId</c>, <c>ChangedAt</c> and <c>Ancestors</c> (when there are any), nothing else.
    /// </summary>
    internal ObjectInfo Info => new(ObjectKind.DeletedSetShard, Lamport, Id16.Nil, ChangedAt, Ancestors, null, null, null);
}
