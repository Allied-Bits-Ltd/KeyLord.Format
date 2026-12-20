// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Attachments;

using System.Security.Cryptography;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// Reassembles an attachment into a file or a caller-supplied stream. Neither receives anything that has not been verified.
/// </summary>
internal static class AttachmentAssembler
{
    /// <summary>
    /// Writes the attachment content to a temporary file next to the destination, checks it and moves it into place.
    /// On any failure the temporary file is deleted.
    /// </summary>
    /// <param name="attachmentId">The object identifier of the attachment.</param>
    /// <param name="attachment">The attachment body.</param>
    /// <param name="chunk">Looks a chunk up by its object identifier; null when it is not available.</param>
    /// <param name="destinationPath">The file to create; it must not exist.</param>
    /// <param name="random">The random source for the temporary name.</param>
    /// <returns>The outcome; the destination exists only when it is <see cref="AttachmentExtractStatus.Ok"/>.</returns>
    /// <exception cref="IOException">The destination exists or cannot be written.</exception>
    public static AttachmentExtractStatus Extract(
        Id16 attachmentId,
        AttachmentBody attachment,
        Func<Id16, (ObjectInfo Info, ChunkBody Body)?> chunk,
        string destinationPath,
        IRandomSource random)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        ArgumentNullException.ThrowIfNull(chunk);
        ArgumentException.ThrowIfNullOrEmpty(destinationPath);
        ArgumentNullException.ThrowIfNull(random);

        var shape = CheckShape(attachment);
        if (shape != AttachmentExtractStatus.Ok)
        {
            return shape;
        }

        var destination = Path.GetFullPath(destinationPath);
        var suffix = new byte[8];
        random.Fill(suffix);
        var temp = destination + ".tmp-" + Convert.ToHexStringLower(suffix);

        var status = AttachmentExtractStatus.Ok;
        var written = false;
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                status = CopyVerified(attachmentId, attachment, chunk, output);
                if (status == AttachmentExtractStatus.Ok)
                {
                    output.Flush(flushToDisk: true);
                }
            }

            if (status == AttachmentExtractStatus.Ok)
            {
                File.Move(temp, destination, overwrite: false);
                written = true;
            }
        }
        finally
        {
            if (!written && File.Exists(temp))
            {
                File.Delete(temp);
            }
        }

        return status;
    }

    /// <summary>
    /// Writes the attachment content to a caller-supplied stream in two passes. The first pass reads every chunk and checks the
    /// chunk order and parents, the size and the SHA-256 without writing anything; only when it succeeds does the second pass
    /// read the chunks again and write them to the stream. Nothing else is written anywhere: no temporary file is created.
    /// </summary>
    /// <param name="attachmentId">The object identifier of the attachment.</param>
    /// <param name="attachment">The attachment body.</param>
    /// <param name="chunk">Looks a chunk up by its object identifier; null when it is not available.</param>
    /// <param name="destination">The writable stream that receives the content.</param>
    /// <returns>
    /// The outcome. When the first pass fails, nothing has been written to the stream. The second pass only fails if the chunk
    /// lookup returns different content the second time; the stream may then hold part of the content.
    /// </returns>
    /// <exception cref="ArgumentException">The stream cannot be written.</exception>
    public static AttachmentExtractStatus Extract(
        Id16 attachmentId,
        AttachmentBody attachment,
        Func<Id16, (ObjectInfo Info, ChunkBody Body)?> chunk,
        Stream destination)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        ArgumentNullException.ThrowIfNull(chunk);
        ArgumentNullException.ThrowIfNull(destination);
        if (!destination.CanWrite)
        {
            throw new ArgumentException("The stream cannot be written.", nameof(destination));
        }

        var status = CheckShape(attachment);
        if (status == AttachmentExtractStatus.Ok)
        {
            status = CopyVerified(attachmentId, attachment, chunk, Stream.Null);
        }

        return status == AttachmentExtractStatus.Ok ? CopyVerified(attachmentId, attachment, chunk, destination) : status;
    }

    private static AttachmentExtractStatus CheckShape(AttachmentBody attachment)
    {
        if (attachment.Size is < 0 or > FormatLimits.MaxAttachmentSize)
        {
            return AttachmentExtractStatus.SizeMismatch;
        }

        return attachment.Chunks.Count != AttachmentChunkReader.ChunkCount(attachment.Size)
            ? AttachmentExtractStatus.ChunkCountMismatch
            : AttachmentExtractStatus.Ok;
    }

    /// <summary>Writes the chunks in order, then checks the SHA-256 of what was written against the attachment.</summary>
    private static AttachmentExtractStatus CopyVerified(
        Id16 attachmentId,
        AttachmentBody attachment,
        Func<Id16, (ObjectInfo Info, ChunkBody Body)?> chunk,
        Stream output)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var status = WriteChunks(attachmentId, attachment, chunk, output, hash);
        if (status == AttachmentExtractStatus.Ok
            && !CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), attachment.Sha256.Span))
        {
            status = AttachmentExtractStatus.HashMismatch;
        }

        return status;
    }

    private static AttachmentExtractStatus WriteChunks(
        Id16 attachmentId,
        AttachmentBody attachment,
        Func<Id16, (ObjectInfo Info, ChunkBody Body)?> chunk,
        Stream output,
        IncrementalHash hash)
    {
        long total = 0;
        for (var position = 0; position < attachment.Chunks.Count; position++)
        {
            if (chunk(attachment.Chunks[position]) is not { } found)
            {
                return AttachmentExtractStatus.MissingChunk;
            }

            if (found.Info.Parent != attachmentId)
            {
                return AttachmentExtractStatus.ChunkParentMismatch;
            }

            if (found.Body.Index != position)
            {
                return AttachmentExtractStatus.ChunkIndexMismatch;
            }

            var data = found.Body.Data;
            total += data.Length;
            if (total > attachment.Size)
            {
                return AttachmentExtractStatus.SizeMismatch;
            }

            hash.AppendData(data.Span);
            output.Write(data.Span);
        }

        return total == attachment.Size ? AttachmentExtractStatus.Ok : AttachmentExtractStatus.SizeMismatch;
    }
}
