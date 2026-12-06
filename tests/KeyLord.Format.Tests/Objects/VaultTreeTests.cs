// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Buffers.Binary;
using KeyLord.Format.Objects;
using Xunit;

public class VaultTreeTests
{
    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");

    private static Id16 IdOf(int n)
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(12), n);
        bytes[6] = 0x40;
        bytes[8] = 0x80;
        return Id16.FromBytes(bytes);
    }

    private static VaultTreeNode Node(int n, ObjectKind kind, int? parent, long lamport = 1, Id16? device = null) =>
        new(IdOf(n), kind, parent is { } p ? IdOf(p) : null, lamport, device ?? Device, IdOf(1000 + n));

    [Fact]
    public void Tree_RecordWithMissingParent_AtRoot()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Record, 99) });

        Assert.Null(tree.EffectiveParent(IdOf(1)));
        Assert.False(tree.IsHidden(IdOf(1)));
        Assert.Equal(new[] { IdOf(1) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_RecordWhoseParentIsRecord_AtRoot()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Record, null), Node(2, ObjectKind.Record, 1) });

        Assert.Null(tree.EffectiveParent(IdOf(2)));
        Assert.Equal(new[] { IdOf(2) }, tree.MovedToRoot);
        Assert.False(tree.IsHidden(IdOf(2)));
    }

    [Fact]
    public void Tree_FolderWhoseParentIsRecord_AtRoot()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Record, null), Node(2, ObjectKind.Folder, 1) });
        Assert.Null(tree.EffectiveParent(IdOf(2)));
        Assert.Contains(IdOf(2), tree.MovedToRoot);
    }

    [Fact]
    public void Tree_AttachmentWithMissingRecord_Hidden()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Attachment, 99) });

        Assert.True(tree.IsHidden(IdOf(1)));
        Assert.Null(tree.EffectiveParent(IdOf(1)));
        Assert.Empty(tree.MovedToRoot);
    }

    [Fact]
    public void Tree_AttachmentWithoutParent_Hidden()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Attachment, null) });
        Assert.True(tree.IsHidden(IdOf(1)));
    }

    [Fact]
    public void Tree_AttachmentUnderFolder_Hidden()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Folder, null), Node(2, ObjectKind.Attachment, 1) });
        Assert.True(tree.IsHidden(IdOf(2)));
        Assert.False(tree.IsHidden(IdOf(1)));
    }

    [Fact]
    public void Tree_ChunkWhoseAttachmentIsHidden_Hidden()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Attachment, 99), Node(2, ObjectKind.AttachmentChunk, 1) });

        Assert.True(tree.IsHidden(IdOf(1)));
        Assert.True(tree.IsHidden(IdOf(2)));
        Assert.Equal(IdOf(1), tree.EffectiveParent(IdOf(2)));
    }

    [Fact]
    public void Tree_ChunkUnderVisibleAttachment_Visible()
    {
        var tree = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Record, null),
            Node(2, ObjectKind.Attachment, 1),
            Node(3, ObjectKind.AttachmentChunk, 2),
        });

        Assert.False(tree.IsHidden(IdOf(2)));
        Assert.False(tree.IsHidden(IdOf(3)));
        Assert.Equal(IdOf(2), tree.EffectiveParent(IdOf(3)));
    }

    [Fact]
    public void Tree_ChunkWithMissingAttachment_Hidden()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.AttachmentChunk, 99) });
        Assert.True(tree.IsHidden(IdOf(1)));
    }

    [Fact]
    public void Tree_UnknownKindUnderRecordOrAttachment_KeepsParent()
    {
        var tree = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Record, null),
            Node(2, ObjectKind.Attachment, 1),
            Node(3, (ObjectKind)42, 1),
            Node(4, (ObjectKind)43, 2),
        });

        Assert.Equal(IdOf(1), tree.EffectiveParent(IdOf(3)));
        Assert.Equal(IdOf(2), tree.EffectiveParent(IdOf(4)));
        Assert.False(tree.IsHidden(IdOf(3)));
        Assert.False(tree.IsHidden(IdOf(4)));
        Assert.Empty(tree.MovedToRoot);
    }

    [Fact]
    public void Tree_UnknownKindUnderHiddenObject_Hidden()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Attachment, 99), Node(2, (ObjectKind)42, 1) });
        Assert.True(tree.IsHidden(IdOf(2)));
    }

    [Fact]
    public void Tree_UnknownKindWithMissingParent_AtRoot()
    {
        var tree = VaultTree.Build(new[] { Node(1, (ObjectKind)42, 99) });
        Assert.Null(tree.EffectiveParent(IdOf(1)));
        Assert.False(tree.IsHidden(IdOf(1)));
        Assert.Equal(new[] { IdOf(1) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_TwoFolderCycle_GreatestLamportMovesToRoot()
    {
        var tree = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Folder, 2, lamport: 5),
            Node(2, ObjectKind.Folder, 1, lamport: 9),
            Node(3, ObjectKind.Record, 1),
        });

        Assert.Null(tree.EffectiveParent(IdOf(2)));
        Assert.Equal(IdOf(2), tree.EffectiveParent(IdOf(1)));
        Assert.Equal(IdOf(1), tree.EffectiveParent(IdOf(3)));
        Assert.Equal(new[] { IdOf(2) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_CycleTieOnLamport_BrokenByDeviceThenChange()
    {
        var low = Id16.Parse("00000000-0000-4000-8000-000000000001");
        var high = Id16.Parse("ffffffff-ffff-4fff-8fff-ffffffffffff");

        var byDevice = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Folder, 2, 7, high),
            Node(2, ObjectKind.Folder, 1, 7, low),
        });
        Assert.Null(byDevice.EffectiveParent(IdOf(1)));
        Assert.Equal(IdOf(1), byDevice.EffectiveParent(IdOf(2)));

        var byChange = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Folder, 2, 7),
            Node(2, ObjectKind.Folder, 1, 7),
        });
        Assert.Null(byChange.EffectiveParent(IdOf(2)));
        Assert.Equal(IdOf(2), byChange.EffectiveParent(IdOf(1)));
    }

    [Fact]
    public void Tree_FolderMovedToItself_SelfCycleMovesToRoot()
    {
        var tree = VaultTree.Build(new[] { Node(1, ObjectKind.Folder, 1) });
        Assert.Null(tree.EffectiveParent(IdOf(1)));
        Assert.Equal(new[] { IdOf(1) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_TwoSeparateCycles_BothRepaired()
    {
        var tree = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Folder, 2, 3),
            Node(2, ObjectKind.Folder, 1, 4),
            Node(3, ObjectKind.Folder, 4, 8),
            Node(4, ObjectKind.Folder, 3, 6),
        });

        Assert.Equal(new[] { IdOf(2), IdOf(3) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_FolderAtDepth64_Stays_Depth65_MovesToRoot()
    {
        var nodes = new List<VaultTreeNode> { Node(1, ObjectKind.Folder, null) };
        for (var i = 2; i <= 66; i++)
        {
            nodes.Add(Node(i, ObjectKind.Folder, i - 1));
        }

        var tree = VaultTree.Build(nodes);

        Assert.Equal(IdOf(63), tree.EffectiveParent(IdOf(64)));
        Assert.Null(tree.EffectiveParent(IdOf(65)));
        Assert.Equal(IdOf(65), tree.EffectiveParent(IdOf(66)));
        Assert.Equal(new[] { IdOf(65) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_FolderAtDepth65_MovesToRoot()
    {
        var nodes = new List<VaultTreeNode> { Node(1, ObjectKind.Folder, null) };
        for (var i = 2; i <= 65; i++)
        {
            nodes.Add(Node(i, ObjectKind.Folder, i - 1));
        }

        var tree = VaultTree.Build(nodes);

        Assert.Null(tree.EffectiveParent(IdOf(65)));
        Assert.Equal(new[] { IdOf(65) }, tree.MovedToRoot);
    }

    [Fact]
    public void Tree_ValidTree_MovedToRootEmpty_NothingHidden()
    {
        var tree = VaultTree.Build(new[]
        {
            Node(1, ObjectKind.Folder, null),
            Node(2, ObjectKind.Folder, 1),
            Node(3, ObjectKind.Record, 2),
            Node(4, ObjectKind.Record, null),
            Node(5, ObjectKind.Attachment, 3),
            Node(6, ObjectKind.AttachmentChunk, 5),
        });

        Assert.Empty(tree.MovedToRoot);
        for (var i = 1; i <= 6; i++)
        {
            Assert.False(tree.IsHidden(IdOf(i)));
        }

        Assert.Equal(IdOf(2), tree.EffectiveParent(IdOf(3)));
        Assert.Null(tree.EffectiveParent(IdOf(4)));
    }

    [Fact]
    public void Tree_DeepChainOfUnknownKinds_DoesNotOverflowTheStack()
    {
        var nodes = new List<VaultTreeNode> { Node(1, (ObjectKind)42, null) };
        for (var i = 2; i <= 50_000; i++)
        {
            nodes.Add(Node(i, (ObjectKind)42, i - 1));
        }

        var tree = VaultTree.Build(nodes);
        Assert.Empty(tree.MovedToRoot);
    }

    [Fact]
    public void Tree_DuplicateId_IsRejected()
    {
        Assert.Throws<ArgumentException>(() => VaultTree.Build(new[] { Node(1, ObjectKind.Folder, null), Node(1, ObjectKind.Record, null) }));
    }

    [Fact]
    public void Tree_UnknownId_IsRejected()
    {
        var tree = VaultTree.Build([]);
        Assert.Throws<ArgumentException>(() => tree.EffectiveParent(IdOf(1)));
        Assert.Throws<ArgumentException>(() => tree.IsHidden(IdOf(1)));
    }
}
