// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.ReId;

using System.Security.Cryptography;
using System.Text;
using KeyLord.Format.Crypto;

/// <summary>
/// The re-identification mapping of one re-ID epoch: the deterministic renaming of object and change identifiers under that
/// epoch's ID key. Owns the key and wipes it on disposal.
/// </summary>
/// <remarks>
/// Apply it to every object of Kinds 1 to 4 and 7 and of unknown Kinds, and to device-local state keyed by object or change
/// identifiers (pending edits, seen change identifiers, UI state). Objects of the derived-ID Kinds (5, 6, 8 and 9) are not
/// renamed through it: they get the new epoch's derived identifiers.
/// </remarks>
public sealed class ReIdMap : IDisposable
{
    private const int IdLength = 16;

    private static readonly byte[] ChangeLabel = Encoding.ASCII.GetBytes("KLRECH4");
    private static readonly byte[] ShardLabel = Encoding.ASCII.GetBytes("KLRESH4");

    private readonly SecretBuffer _idKey;
    private bool _disposed;

    /// <summary>Initializes a new instance of the <see cref="ReIdMap"/> class and takes ownership of the key.</summary>
    /// <param name="epoch">The re-ID epoch.</param>
    /// <param name="idKey">The 32-byte ID key of that epoch. It is disposed with this instance, or at once if this constructor throws.</param>
    internal ReIdMap(uint epoch, SecretBuffer idKey)
    {
        ArgumentNullException.ThrowIfNull(idKey);
        if (idKey.Length != 32)
        {
            idKey.Dispose();
            throw new ArgumentException("An ID key is exactly 32 bytes.", nameof(idKey));
        }

        Epoch = epoch;
        _idKey = idKey;
    }

    /// <summary>Gets the re-ID epoch whose ID key this mapping uses.</summary>
    public uint Epoch { get; }

    /// <summary>Maps an object identifier: <c>DerivedId(e, "KLREID4" || x)</c>, with the UUID version 4 bits set.</summary>
    /// <param name="objectId">The identifier before the re-ID.</param>
    /// <returns>The identifier after the re-ID.</returns>
    /// <exception cref="ObjectDisposedException">The mapping has been disposed.</exception>
    public Id16 MapId(Id16 objectId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return KeyDerivation.DerivedId(_idKey.Span, DerivedIdLabels.ReIdObject(objectId));
    }

    /// <summary>Maps a change identifier: the first 16 bytes of HMAC-SHA256(IdKey(e), <c>"KLRECH4"</c> || c), with no version bits.</summary>
    /// <param name="changeId">The change identifier before the re-ID.</param>
    /// <returns>The change identifier after the re-ID.</returns>
    /// <exception cref="ObjectDisposedException">The mapping has been disposed.</exception>
    public Id16 MapChange(Id16 changeId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Span<byte> data = stackalloc byte[7 + IdLength];
        ChangeLabel.CopyTo(data);
        changeId.WriteTo(data[7..]);
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(_idKey.Span, data, mac);
        return Id16.FromBytes(mac[..IdLength]);
    }

    /// <summary>Wipes the ID key.</summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _idKey.Dispose();
    }

    /// <summary>
    /// Computes the change identifier of a rebuilt deleted-set shard: the first 16 bytes of HMAC-SHA256(IdKey(e),
    /// <c>"KLRESH4"</c> || u8(s) || the mapped input change identifiers sorted by raw bytes || SHA-256(ObjectInfo element) ||
    /// SHA-256(Body element)).
    /// </summary>
    /// <param name="shard">The shard number.</param>
    /// <param name="mappedInputChangeIds">The mapped change identifiers of every input, in any order; all of them count, not only those kept as ancestors.</param>
    /// <param name="encodedInfo">The complete encoded <c>0x0001 ObjectInfo</c> element of the result, header included.</param>
    /// <param name="encodedBody">The complete encoded <c>0x0002 Body</c> element of the result, header included.</param>
    /// <returns>The change identifier, with no version bits.</returns>
    internal Id16 RebuiltShardChangeId(byte shard, IEnumerable<Id16> mappedInputChangeIds, ReadOnlySpan<byte> encodedInfo, ReadOnlySpan<byte> encodedBody)
    {
        ArgumentNullException.ThrowIfNull(mappedInputChangeIds);
        ObjectDisposedException.ThrowIf(_disposed, this);
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _idKey.Span);
        hmac.AppendData(ShardLabel);
        hmac.AppendData([shard]);
        Span<byte> id = stackalloc byte[IdLength];
        foreach (var input in mappedInputChangeIds.Order())
        {
            input.WriteTo(id);
            hmac.AppendData(id);
        }

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(encodedInfo, digest);
        hmac.AppendData(digest);
        SHA256.HashData(encodedBody, digest);
        hmac.AppendData(digest);
        Span<byte> mac = stackalloc byte[32];
        hmac.GetHashAndReset(mac);
        return Id16.FromBytes(mac[..IdLength]);
    }
}
