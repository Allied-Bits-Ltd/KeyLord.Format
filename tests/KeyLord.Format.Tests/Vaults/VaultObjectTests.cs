// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Vaults;

using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Vaults;
using Xunit;

public class VaultObjectTests
{
    private static readonly VaultTimestamp Now = VaultTimestamp.FromDateTimeOffset(TestVaults.Now);

    [Fact]
    public void IsEditable_FalseForTombstonesAndChunks()
    {
        var id = Id16.Parse("a0a0a0a0-0000-4000-8000-000000000001");
        Assert.False(new VaultObject(id, id, Info(ObjectKind.Tombstone), new TombstoneBody(Now, ObjectKind.Record), 0).IsEditable);
        Assert.False(new VaultObject(id, id, Info(ObjectKind.AttachmentChunk), new ChunkBody(0, ReadOnlyMemory<byte>.Empty), 0).IsEditable);
        Assert.True(new VaultObject(id, id, Info(ObjectKind.Record), NewRecord(), 0).IsEditable);
        Assert.True(new VaultObject(id, id, Info(ObjectKind.Folder), new FolderBody("f", Now, Now, null), 0).IsEditable);
    }

    private static ObjectInfo Info(ObjectKind kind) => new(kind, 1, TestVaults.DeviceId, Now, [], null, TestVaults.WriterVersion, null);

    private static RecordBody NewRecord() => new("title", Now, Now, null, "login", null, [], [], null, null, []);
}
