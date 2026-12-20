// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Objects;

using System.Security.Cryptography;
using KeyLord.Format.Attachments;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Tlv;
using Xunit;

public sealed class AttachmentTests : IDisposable
{
    private static readonly Id16 Device = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly Id16 AttachmentId = Id16.Parse("aaaaaaaa-2222-4333-8444-555555555555");
    private static readonly VaultTimestamp Stamp = new(1_700_000_000_000L);

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "klf-" + Guid.NewGuid().ToString("N"));

    public AttachmentTests()
    {
        Directory.CreateDirectory(_folder);
    }

    public void Dispose()
    {
        Directory.Delete(_folder, recursive: true);
    }

    private static void AssertCorrupt(Func<object?> act)
    {
        var ex = Assert.Throws<VaultFormatException>(act);
        Assert.Equal(FormatError.Corrupt, ex.Category);
    }

    private static TlvElement Str(ushort tag, string value) => TlvElement.OfString(tag, value);

    private static List<TlvElement> AttachmentChildren(string name, long size, int chunkCount)
    {
        var children = new List<TlvElement>
        {
            Str(0x0002, name),
            TlvElement.OfInt64(0x0003, size),
            TlvElement.OfBytes(0x0004, new byte[32]),
            TlvElement.OfTimestamp(0x0007, Stamp),
        };
        if (chunkCount > 0)
        {
            children.Add(TlvElement.OfContainer(
                0x0005,
                Enumerable.Range(0, chunkCount).Select(i => TlvElement.OfId(0x0001, TlvType.ObjectRef, ChunkId(i)))));
        }

        return children;
    }

    private static TlvElement Body(IEnumerable<TlvElement> children) => TlvElement.OfContainer(0x0002, children);

    private static Id16 ChunkId(int index)
    {
        var bytes = new byte[16];
        bytes[0] = 0xCC;
        bytes[15] = (byte)index;
        return Id16.FromBytes(bytes);
    }

    private static ObjectInfo ChunkInfo(Id16 parent) =>
        new(ObjectKind.AttachmentChunk, 1, Device, Stamp, [], parent, null, null);

    private static byte[] Content(int size) => TestBytes.Seq(7, size);

    private static (AttachmentBody Attachment, Dictionary<Id16, (ObjectInfo Info, ChunkBody Body)> Chunks) Build(byte[] content)
    {
        using var reader = new AttachmentChunkReader(new MemoryStream(content));
        var chunks = new Dictionary<Id16, (ObjectInfo Info, ChunkBody Body)>();
        var ids = new List<Id16>();
        var index = 0;
        foreach (var data in reader.ReadChunks())
        {
            var id = ChunkId(index);
            ids.Add(id);
            chunks[id] = (ChunkInfo(AttachmentId), new ChunkBody(index, data));
            index++;
        }

        var attachment = new AttachmentBody("file.bin", reader.Size, reader.Sha256, ids, null, Stamp);
        return (attachment, chunks);
    }

    private static Func<Id16, (ObjectInfo Info, ChunkBody Body)?> Lookup(Dictionary<Id16, (ObjectInfo Info, ChunkBody Body)> chunks) =>
        id => chunks.TryGetValue(id, out var found) ? found : null;

    private static List<TlvElement> ChunkChildren(long index, int length) =>
        [TlvElement.OfInt64(0x0001, index), TlvElement.OfBytes(0x0002, new byte[length])];

    private static AttachmentExtractStatus Extract(AttachmentBody attachment, Dictionary<Id16, (ObjectInfo Info, ChunkBody Body)> chunks, string destination) =>
        AttachmentAssembler.Extract(AttachmentId, attachment, Lookup(chunks), destination, new DeterministicRandom("tmp"));

    private static AttachmentExtractStatus ExtractToStream(AttachmentBody attachment, Dictionary<Id16, (ObjectInfo Info, ChunkBody Body)> chunks, Stream destination) =>
        AttachmentAssembler.Extract(AttachmentId, attachment, Lookup(chunks), destination);

    private static void AssertEmpty(MemoryStream stream)
    {
        Assert.Equal(0, stream.Length);
        Assert.Equal(0, stream.Position);
    }

    private string Destination() => Path.Combine(_folder, "out.bin");

    private void AssertNoFileNoTemp() => Assert.Empty(Directory.GetFileSystemEntries(_folder));

    [Theory]
    [InlineData(0L, 0)]
    [InlineData(1L, 1)]
    [InlineData(1_047_552L, 1)]
    [InlineData(1_047_553L, 2)]
    [InlineData(2_621_440L, 3)]
    [InlineData(268_435_456L, 257)]
    public void ChunkCount(long size, int count)
    {
        Assert.Equal(count, AttachmentChunkReader.ChunkCount(size));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1_047_552)]
    [InlineData(1_047_553)]
    public void Chunker_Boundaries_RoundTrip(int size)
    {
        var content = Content(size);
        var (attachment, chunks) = Build(content);

        var expectedLengths = size switch
        {
            0 => Array.Empty<int>(),
            1_047_552 => new[] { 1_047_552 },
            _ => new[] { 1_047_552, 1 },
        };
        Assert.Equal(expectedLengths, attachment.Chunks.Select(id => chunks[id].Body.Data.Length).ToArray());
        Assert.Equal(expectedLengths.Length, AttachmentChunkReader.ChunkCount(size));
        Assert.Equal(size, attachment.Size);
        Assert.Equal(SHA256.HashData(content), attachment.Sha256.ToArray());

        var destination = Destination();
        Assert.Equal(AttachmentExtractStatus.Ok, Extract(attachment, chunks, destination));
        Assert.Equal(content, File.ReadAllBytes(destination));
        Assert.Equal(new[] { destination }, Directory.GetFileSystemEntries(_folder));
    }

    [Fact]
    public void FullChunkPlaintext_IsExactly1048576()
    {
        var body = BodyCodec.Encode(new ChunkBody(0, new byte[1_047_552]));
        var plaintext = ObjectPlaintextCodec.Encode(ChunkInfo(AttachmentId), body);
        Assert.Equal(1_048_576, plaintext.Length);
    }

    [Fact]
    public void Attachment_RoundTripsAllElements()
    {
        var unknown = TlvElement.OfInt64(0x8FF0, 5);
        var unknownInList = TlvElement.OfInt64(0x8FF1, 6);
        var (built, _) = Build(Content(1_047_553));
        var body = new AttachmentBody(built.Name, built.Size, built.Sha256, built.Chunks, "text/plain", Stamp)
        {
            UnknownElements = [unknown],
            ChunkListUnknownElements = [unknownInList],
        };

        var info = new ObjectInfo(ObjectKind.Attachment, 1, Device, Stamp, [], null, null, null);
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(info, BodyCodec.Encode(body)));
        var decoded = Assert.IsType<AttachmentBody>(BodyCodec.Decode(ObjectKind.Attachment, plaintext.Body));

        Assert.Equal(body.Name, decoded.Name);
        Assert.Equal(body.Size, decoded.Size);
        Assert.Equal(body.Sha256.ToArray(), decoded.Sha256.ToArray());
        Assert.Equal(body.Chunks, decoded.Chunks);
        Assert.Equal("text/plain", decoded.MediaType);
        Assert.Equal(Stamp, decoded.Created);
        Assert.Equal(0x8FF0, Assert.Single(decoded.UnknownElements).Tag);
        Assert.Equal(0x8FF1, Assert.Single(decoded.ChunkListUnknownElements).Tag);
    }

    [Fact]
    public void Chunk_RoundTrips()
    {
        var body = new ChunkBody(3, new byte[] { 1, 2, 3 });
        var plaintext = ObjectPlaintextCodec.Decode(ObjectPlaintextCodec.Encode(ChunkInfo(AttachmentId), BodyCodec.Encode(body)));
        var decoded = Assert.IsType<ChunkBody>(BodyCodec.Decode(ObjectKind.AttachmentChunk, plaintext.Body));
        Assert.Equal(3, decoded.Index);
        Assert.Equal(new byte[] { 1, 2, 3 }, decoded.Data.ToArray());
    }

    [Fact]
    public void Attachment_ChunkCountMismatch_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 1_047_553, 1))));
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 0, 1))));
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 5, 0))));
        Assert.IsType<AttachmentBody>(BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 1_047_553, 2))));
        Assert.IsType<AttachmentBody>(BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 0, 0))));
    }

    [Fact]
    public void Attachment_Size268435457_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 268_435_457, 257))));
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", -1, 0))));
        Assert.IsType<AttachmentBody>(BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren("a", 268_435_456, 257))));
    }

    [Fact]
    public void Attachment_Name256Runes_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren(new string('x', 256), 0, 0))));
        Assert.IsType<AttachmentBody>(BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren(new string('x', 255), 0, 0))));
        var emoji255 = string.Concat(Enumerable.Repeat("\U0001F600", 255));
        Assert.IsType<AttachmentBody>(BodyCodec.Decode(ObjectKind.Attachment, Body(AttachmentChildren(emoji255, 0, 0))));
    }

    [Fact]
    public void Attachment_Sha256WrongLength_IsCorrupt()
    {
        var children = AttachmentChildren("a", 0, 0);
        children[2] = TlvElement.OfBytes(0x0004, new byte[31]);
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.Attachment, Body(children)));
    }

    [Fact]
    public void Chunk_Data1047553_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.AttachmentChunk, Body(ChunkChildren(0, 1_047_553))));
        Assert.IsType<ChunkBody>(BodyCodec.Decode(ObjectKind.AttachmentChunk, Body(ChunkChildren(0, 1_047_552))));
    }

    [Fact]
    public void Chunk_EmptyData_OrNegativeIndex_IsCorrupt()
    {
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.AttachmentChunk, Body(ChunkChildren(0, 0))));
        AssertCorrupt(() => BodyCodec.Decode(ObjectKind.AttachmentChunk, Body(ChunkChildren(-1, 1))));
    }

    [Fact]
    public void Extract_WrongParent_ChunkParentMismatch_NoFileNoTemp()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        var first = attachment.Chunks[0];
        chunks[first] = (ChunkInfo(ChunkId(99)), chunks[first].Body);
        Assert.Equal(AttachmentExtractStatus.ChunkParentMismatch, Extract(attachment, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_NoParent_ChunkParentMismatch()
    {
        var (attachment, chunks) = Build(Content(10));
        var first = attachment.Chunks[0];
        chunks[first] = (new ObjectInfo(ObjectKind.AttachmentChunk, 1, Device, Stamp, [], null, null, null), chunks[first].Body);
        Assert.Equal(AttachmentExtractStatus.ChunkParentMismatch, Extract(attachment, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_SwappedChunks_ChunkIndexMismatch()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        var swapped = new AttachmentBody(attachment.Name, attachment.Size, attachment.Sha256, [attachment.Chunks[1], attachment.Chunks[0]], null, Stamp);
        Assert.Equal(AttachmentExtractStatus.ChunkIndexMismatch, Extract(swapped, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_HashMismatch_NoFileNoTemp()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        var wrong = new AttachmentBody(attachment.Name, attachment.Size, new byte[32], attachment.Chunks, null, Stamp);
        Assert.Equal(AttachmentExtractStatus.HashMismatch, Extract(wrong, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_ChunkLookupReturnsNull_MissingChunk_NoFileNoTemp()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        chunks.Remove(attachment.Chunks[1]);
        Assert.Equal(AttachmentExtractStatus.MissingChunk, Extract(attachment, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_ChunkListShorterThanSize_ChunkCountMismatch_NoFileNoTemp()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        var shorter = new AttachmentBody(attachment.Name, attachment.Size, attachment.Sha256, [attachment.Chunks[0]], null, Stamp);
        Assert.Equal(AttachmentExtractStatus.ChunkCountMismatch, Extract(shorter, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_TotalBytesDifferFromSize_SizeMismatch_NoFileNoTemp()
    {
        var (attachment, chunks) = Build(Content(1_047_600));
        var wrong = new AttachmentBody(attachment.Name, attachment.Size - 1, attachment.Sha256, attachment.Chunks, null, Stamp);
        Assert.Equal(AttachmentExtractStatus.SizeMismatch, Extract(wrong, chunks, Destination()));
        AssertNoFileNoTemp();
    }

    [Fact]
    public void Extract_DestinationExists_NotOverwritten()
    {
        var (attachment, chunks) = Build(Content(100));
        var destination = Destination();
        File.WriteAllBytes(destination, new byte[] { 9, 9 });
        Assert.ThrowsAny<IOException>(() => Extract(attachment, chunks, destination));
        Assert.Equal(new byte[] { 9, 9 }, File.ReadAllBytes(destination));
        Assert.Equal(new[] { destination }, Directory.GetFileSystemEntries(_folder));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1_047_552)]
    [InlineData(1_047_553)]
    [InlineData(2_621_440)]
    public void ExtractToStream_RoundTrips_AndCreatesNoFile(int size)
    {
        var content = Content(size);
        var (attachment, chunks) = Build(content);

        using var output = new WriteOnlyStream();
        Assert.Equal(AttachmentExtractStatus.Ok, ExtractToStream(attachment, chunks, output));
        Assert.Equal(content, output.Written.ToArray());
        AssertNoFileNoTemp();
    }

    [Fact]
    public void ExtractToStream_HashMismatch_WritesNothing()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        var wrong = new AttachmentBody(attachment.Name, attachment.Size, new byte[32], attachment.Chunks, null, Stamp);

        using var output = new MemoryStream();
        Assert.Equal(AttachmentExtractStatus.HashMismatch, ExtractToStream(wrong, chunks, output));
        AssertEmpty(output);
        AssertNoFileNoTemp();
    }

    [Fact]
    public void ExtractToStream_DestinationThrows_ExceptionPropagates()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        using var output = new FailingStream(failOnWrite: 2);
        Assert.Throws<IOException>(() => ExtractToStream(attachment, chunks, output));
        Assert.Equal(2, output.Writes);
    }

    [Fact]
    public void ExtractToStream_SizeMismatch()
    {
        var (attachment, chunks) = Build(Content(1_047_600));
        var wrong = new AttachmentBody(attachment.Name, attachment.Size - 1, attachment.Sha256, attachment.Chunks, null, Stamp);
        using var output = new MemoryStream();
        Assert.Equal(AttachmentExtractStatus.SizeMismatch, ExtractToStream(wrong, chunks, output));
        AssertEmpty(output);
        var negative = new AttachmentBody(attachment.Name, -1, attachment.Sha256, attachment.Chunks, null, Stamp);
        Assert.Equal(AttachmentExtractStatus.SizeMismatch, ExtractToStream(negative, chunks, output));
        AssertEmpty(output);
    }

    [Fact]
    public void ExtractToStream_ChunkChecks()
    {
        var (attachment, chunks) = Build(Content(1_047_553));
        var swapped = new AttachmentBody(attachment.Name, attachment.Size, attachment.Sha256, [attachment.Chunks[1], attachment.Chunks[0]], null, Stamp);
        using var output = new MemoryStream();
        Assert.Equal(AttachmentExtractStatus.ChunkIndexMismatch, ExtractToStream(swapped, chunks, output));
        AssertEmpty(output);

        var shorter = new AttachmentBody(attachment.Name, attachment.Size, attachment.Sha256, [attachment.Chunks[0]], null, Stamp);
        Assert.Equal(AttachmentExtractStatus.ChunkCountMismatch, ExtractToStream(shorter, chunks, output));
        AssertEmpty(output);

        var first = attachment.Chunks[0];
        var foreign = new Dictionary<Id16, (ObjectInfo Info, ChunkBody Body)>(chunks) { [first] = (ChunkInfo(ChunkId(99)), chunks[first].Body) };
        Assert.Equal(AttachmentExtractStatus.ChunkParentMismatch, ExtractToStream(attachment, foreign, output));
        AssertEmpty(output);

        chunks.Remove(attachment.Chunks[1]);
        Assert.Equal(AttachmentExtractStatus.MissingChunk, ExtractToStream(attachment, chunks, output));
        AssertEmpty(output);
        AssertNoFileNoTemp();
    }

    [Fact]
    public void ExtractToStream_UnwritableOrNullStream_Throws()
    {
        var (attachment, chunks) = Build(Content(10));
        using var readOnly = new MemoryStream(new byte[4], writable: false);
        Assert.Throws<ArgumentException>(() => ExtractToStream(attachment, chunks, readOnly));
        Assert.Throws<ArgumentNullException>(() => ExtractToStream(attachment, chunks, null!));
    }

    [Fact]
    public void AttachmentAndChunkBodies_ImplementIObjectBody_WithKinds3And7()
    {
        IObjectBody attachment = new AttachmentBody("a", 0, new byte[32], [], null, Stamp);
        IObjectBody chunk = new ChunkBody(0, new byte[1]);
        Assert.Equal(3L, (long)attachment.Kind);
        Assert.Equal(7L, (long)chunk.Kind);
    }

    [Fact]
    public void Reader_Over256MiB_Throws()
    {
        using var reader = new AttachmentChunkReader(new ZeroStream(FormatLimits.MaxAttachmentSize + 1));
        Assert.Throws<ArgumentException>(() =>
        {
            foreach (var chunk in reader.ReadChunks())
            {
                Assert.Equal(FormatLimits.ChunkSize, chunk.Length);
            }
        });
    }

    [Fact]
    public void Reader_Exactly256MiB_Succeeds()
    {
        using var reader = new AttachmentChunkReader(new ZeroStream(FormatLimits.MaxAttachmentSize));
        var count = reader.ReadChunks().Count();
        Assert.Equal(257, count);
        Assert.Equal(FormatLimits.MaxAttachmentSize, reader.Size);
    }

    /// <summary>A forward-only, write-only stream: the extraction must not seek, read back or rely on a file.</summary>
    private sealed class WriteOnlyStream : Stream
    {
        public MemoryStream Written { get; } = new();

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) => Written.Write(buffer);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Written.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>A stream whose n-th write fails.</summary>
    private sealed class FailingStream(int failOnWrite) : MemoryStream
    {
        public int Writes { get; private set; }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (++Writes == failOnWrite)
            {
                throw new IOException("Write failed.");
            }

            base.Write(buffer);
        }
    }

    private sealed class ZeroStream : Stream
    {
        private long _remaining;

        public ZeroStream(long length)
        {
            _remaining = length;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = (int)Math.Min(count, _remaining);
            Array.Clear(buffer, offset, n);
            _remaining -= n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
