// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Vaults;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects;
using KeyLord.Format.Objects.Bodies;

/// <summary>
/// A vault file whose header and key block have been read and whose lineage is valid, before any unlock. It exposes what a
/// trust decision needs and unlocks the rest of the file.
/// </summary>
/// <remarks>
/// <para>
/// The library never disposes the source stream. The caller keeps it open and unmoved between
/// <see cref="VaultFile.ReadLocked(Stream)"/> and a successful unlock, which reads on from the end of the key block.
/// </para>
/// <para>
/// After <see cref="FormatError.WrongCredentials"/> no byte has been read, and the unlock can be tried again. After any other
/// failure the stream is partly consumed and this instance is spent: further unlocks throw <see cref="InvalidOperationException"/>,
/// and the caller reads the file again. After a successful unlock, further unlocks also throw.
/// </para>
/// <para>
/// An instance is single-use and runs one unlock at a time: a call made while another is running throws
/// <see cref="InvalidOperationException"/> before any key derivation.
/// </para>
/// </remarks>
public sealed class LockedVault
{
    private const string WrongCredentialsDetail = "The credentials do not unlock the chosen slot.";

    private readonly Stream _source;
    private readonly byte[] _headerBytes;
    private readonly byte[] _keyBlockBytes;
    private readonly KeyBlock _keyBlock;
    private readonly VaultContext _context;
    private int _state;

    /// <summary>Initializes a new instance of the <see cref="LockedVault"/> class.</summary>
    /// <param name="source">The stream, positioned right after the key block.</param>
    /// <param name="header">The header.</param>
    /// <param name="headerBytes">The 32 header bytes.</param>
    /// <param name="keyBlockBytes">The key block bytes.</param>
    /// <param name="keyBlock">The parsed key block, its lineage validated.</param>
    /// <param name="context">The randomness and clock handed to the unlocked vault.</param>
    /// <param name="verification">How much of the lineage was verified.</param>
    internal LockedVault(Stream source, VaultHeader header, byte[] headerBytes, byte[] keyBlockBytes, KeyBlock keyBlock, VaultContext context, LineageVerification verification)
    {
        _source = source;
        Header = header;
        _headerBytes = headerBytes;
        _keyBlockBytes = keyBlockBytes;
        _keyBlock = keyBlock;
        _context = context;
        KeyBlock = new KeyBlockSummary(header, headerBytes, keyBlockBytes, keyBlock, verification);
    }

    private enum State
    {
        Ready,
        Unlocking,
        Spent,
        Unlocked,
    }

    /// <summary>Gets the header.</summary>
    public VaultHeader Header { get; }

    /// <summary>Gets the public data of the key block for the trust decision.</summary>
    public KeyBlockSummary KeyBlock { get; }

    /// <summary>
    /// Gets or sets a function that returns the highest device-state <c>Counter</c> the caller's trust store records for a
    /// device: its <c>device_states</c> entry, or for the caller's own device its own recorded counter; null when nothing is
    /// recorded. The application supplies it from its trust store before unlocking; the library keeps no trust store. A device
    /// state whose <c>Counter</c> is more than 2^20 above the recorded value is quarantined
    /// (<see cref="QuarantineReason.InvalidCounter"/>). When this property is null, or the function returns null, only the range
    /// 0 to 2^62 is checked.
    /// </summary>
    public Func<Id16, long?>? RecordedDeviceCounter { get; set; }

    /// <summary>
    /// Unlocks the vault with a passphrase slot and reads the rest of the file: the manifest and every object, with all file
    /// consistency checks. Objects that authenticate but fail a later check are quarantined.
    /// </summary>
    /// <remarks>
    /// A successful unlock proves the credentials and the file's internal consistency, not that the key block is trusted. The
    /// caller completes the trust decision (from <see cref="KeyBlock"/>, the verified recipients and its trust store) before
    /// acting on the content: before showing it as trusted, saving, merging or unlocking automatically again.
    /// </remarks>
    /// <param name="slotId">The passphrase slot to use. Only this slot runs Argon2id.</param>
    /// <param name="passphrase">The passphrase. The caller owns and wipes it.</param>
    /// <returns>The unlocked vault. The caller disposes it.</returns>
    /// <exception cref="VaultFormatException">
    /// <see cref="FormatError.WrongCredentials"/> for every failure before the vault data key is obtained (unknown slot, slot that
    /// is not a usable passphrase slot, wrong passphrase), with the same message each time; otherwise
    /// <see cref="FormatError.Tampered"/>, <see cref="FormatError.Corrupt"/> or <see cref="FormatError.UnsupportedVersion"/>.
    /// </exception>
    /// <exception cref="InvalidOperationException">This instance is spent, already unlocked, or another unlock is running.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// Unicode normalization is not available (globalization invariant mode), so no key can be derived from a passphrase. The
    /// instance stays usable.
    /// </exception>
    public UnlockedVault UnlockWithPassphrase(Id16 slotId, ReadOnlySpan<char> passphrase)
        => UnlockWithPassphrase(slotId, passphrase, Argon2id.Derive);

    /// <summary>Unlocks the vault with the given key derivation function.</summary>
    /// <param name="slotId">The passphrase slot to use.</param>
    /// <param name="passphrase">The passphrase.</param>
    /// <param name="deriveKey">The key derivation function of the slot.</param>
    /// <returns>The unlocked vault.</returns>
    internal UnlockedVault UnlockWithPassphrase(Id16 slotId, ReadOnlySpan<char> passphrase, KdfFunction deriveKey)
    {
        ArgumentNullException.ThrowIfNull(deriveKey);
        var previous = (State)Interlocked.CompareExchange(ref _state, (int)State.Unlocking, (int)State.Ready);
        if (previous != State.Ready)
        {
            throw new InvalidOperationException(previous switch
            {
                State.Unlocked => "The vault has already been unlocked; read the file again to unlock it again.",
                State.Unlocking => "Another unlock of this instance is running.",
                _ => "An earlier unlock failed after reading part of the file; read the file again.",
            });
        }

        SecretBuffer? vdk = null;
        try
        {
            var core = _keyBlock.Core;
            vdk = core.Slots.FirstOrDefault(s => s.SlotId == slotId) is PassphraseSlot { IsUsable: true } slot
                ? slot.TryUnwrapVdk(passphrase, Header.VaultId, core.Epoch, core.EpochVerifyKey.Span, deriveKey)
                : null;
        }
        finally
        {
            // No byte of the file has been read yet, so the instance stays usable.
            if (vdk is null)
            {
                Volatile.Write(ref _state, (int)State.Ready);
            }
        }

        if (vdk is null)
        {
            throw new VaultFormatException(FormatError.WrongCredentials, WrongCredentialsDetail);
        }

        Volatile.Write(ref _state, (int)State.Spent);
#pragma warning disable CA2000 // The keys pass to the unlocked vault, or are disposed in the catch block below.
        var keys = VaultKeys.FromVdk(vdk, Header.VaultId, _keyBlock.Core.Epoch);
#pragma warning restore CA2000
        try
        {
            var vault = Open(keys);
            Volatile.Write(ref _state, (int)State.Unlocked);
            return vault;
        }
        catch
        {
            keys.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Unlocks the vault with its vault data key, without any slot, and reads the rest of the file with every check of an
    /// unlock. A writer uses it to read back a file it has just built, before writing it anywhere.
    /// </summary>
    /// <param name="vdk">The 32-byte vault data key of the key block's epoch. It is borrowed: the vault gets its own copy.</param>
    /// <returns>The unlocked vault. The caller disposes it.</returns>
    /// <exception cref="VaultFormatException">
    /// <see cref="FormatError.Tampered"/> when the key does not belong to the core; otherwise as for
    /// <see cref="UnlockWithPassphrase(Id16, ReadOnlySpan{char})"/>.
    /// </exception>
    /// <exception cref="InvalidOperationException">This instance is spent, already unlocked, or another unlock is running.</exception>
    internal UnlockedVault UnlockWithVdk(SecretBuffer vdk)
    {
        ArgumentNullException.ThrowIfNull(vdk);
        if (vdk.Length != 32)
        {
            throw new ArgumentException("The data key must be 32 bytes.", nameof(vdk));
        }

        var previous = (State)Interlocked.CompareExchange(ref _state, (int)State.Spent, (int)State.Ready);
        if (previous != State.Ready)
        {
            throw new InvalidOperationException("This instance cannot be unlocked again; read the file again.");
        }

#pragma warning disable CA2000 // The keys pass to the unlocked vault, or are disposed in the catch block below.
        var keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(vdk.Span), Header.VaultId, _keyBlock.Core.Epoch);
#pragma warning restore CA2000
        try
        {
            var vault = Open(keys);
            Volatile.Write(ref _state, (int)State.Unlocked);
            return vault;
        }
        catch
        {
            keys.Dispose();
            throw;
        }
    }

    private static VaultFormatException Tampered(string detail) => new(FormatError.Tampered, detail);

    private static VaultFormatException Corrupt(string detail) => new(FormatError.Corrupt, detail);

    private static bool SameBytes(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) => CryptographicOperations.FixedTimeEquals(a, b);

    private static QuarantineReason ReasonFor(PlaintextFailure failure) => failure switch
    {
        PlaintextFailure.LamportOutOfRange => QuarantineReason.InvalidLamport,
        PlaintextFailure.InvalidKind => QuarantineReason.InvalidKind,
        _ => QuarantineReason.MalformedPlaintext,
    };

    /// <summary>
    /// Tells whether an exception thrown while decoding authenticated plaintext means that the plaintext is malformed. Such an
    /// object is quarantined instead of failing the whole open.
    /// </summary>
    /// <param name="ex">The exception.</param>
    /// <returns>True for the exception types a decoder can raise on bad input.</returns>
    internal static bool IsDecodeFailure(Exception ex)
        => ex is VaultFormatException or ArgumentException or InvalidOperationException or OverflowException or IndexOutOfRangeException or FormatException;

    private static byte FirstByte(Id16 id)
    {
        Span<byte> bytes = stackalloc byte[16];
        id.WriteTo(bytes);
        return bytes[0];
    }

    /// <summary>Decodes one authenticated object. The result shares no memory with <paramref name="plaintext"/>, which the caller wipes.</summary>
    private static QuarantineReason? DecodeObject(
        SealedObject sealedObject,
        byte[] plaintext,
        DerivedIdChecker checker,
        Func<Id16, long?>? recordedCounter,
        out VaultObject? result)
    {
        result = null;
        ObjectPlaintext? decoded;
        IObjectBody body;
        try
        {
            if (!ObjectPlaintextCodec.TryDecode(plaintext, out decoded, out var failure))
            {
                return ReasonFor(failure);
            }

            body = BodyCodec.Decode(decoded!.Info.Kind, decoded.Body);
        }
        catch (Exception ex) when (IsDecodeFailure(ex))
        {
            return QuarantineReason.MalformedPlaintext;
        }

        var info = decoded.Info;
        if (!sealedObject.ObjectId.IsUuidV4
            || !checker.HasRequiredId(sealedObject.ObjectId, info, body)
            || checker.IsForeignAtDerivedId(sealedObject.ObjectId, info))
        {
            return QuarantineReason.InvalidObjectId;
        }

        if (body is DeviceStateBody state && !DeviceStateComputer.IsCounterAcceptable(state.Counter, recordedCounter?.Invoke(info.DeviceId)))
        {
            return QuarantineReason.InvalidCounter;
        }

        if (body is DeletedSetShardBody shard && shard.Entries.Select(static e => e.ObjectId).Distinct().Count() != shard.Entries.Count)
        {
            return QuarantineReason.MalformedPlaintext;
        }

        if (body is ChunkBody chunk)
        {
            // Chunk data is dropped after the checks; it is unsealed again on extraction.
            if (MemoryMarshal.TryGetArray(chunk.Data, out var segment))
            {
                CryptographicOperations.ZeroMemory(segment.AsSpan());
            }

            body = chunk with { Data = ReadOnlyMemory<byte>.Empty };
        }

        result = new VaultObject(sealedObject.ObjectId, sealedObject.ChangeId, info, body, decoded.UnknownBytes)
        {
            UnknownRootElements = decoded.UnknownRootElements,
            Sealed = sealedObject,
        };
        return null;
    }

    private UnlockedVault Open(VaultKeys keys)
    {
        var core = _keyBlock.Core;
        if (!SameBytes(keys.EpochKey.PublicKey, core.EpochVerifyKey.Span))
        {
            throw Tampered("The epoch key derived from the data key does not match the core.");
        }

        if (core.ReId)
        {
            using var idKey = keys.IdKey();
            if (core.IdKeyCommit is not { } commit || !SameBytes(KeyDerivation.IdKeyCommit(idKey.Span), commit.Span))
            {
                throw Tampered("The ID key commitment does not match the data key.");
            }
        }

        var reader = new FileReader(_source, _headerBytes.Length + _keyBlockBytes.Length);
        if (reader.FileLength > FormatLimits.MaxFileLength)
        {
            throw Corrupt("The file exceeds 4 GiB.");
        }

        var manifest = ReadManifest(reader, keys);
        var sealedObjects = ReadObjects(reader, manifest);
        return Decode(keys, manifest, sealedObjects);
    }

    private Manifest ReadManifest(FileReader reader, VaultKeys keys)
    {
        var sealedManifest = reader.TryReadSealed(manifest: true, static header =>
        {
            if (header.Span[..16].IndexOfAnyExcept((byte)0) >= 0)
            {
                throw Tampered("The first object is not the manifest.");
            }
        }) ?? throw Tampered("The file has no manifest.");

        CheckEpoch(sealedManifest);
        if (!sealedManifest.TryUnseal(keys, out var plaintext))
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw Tampered("The manifest does not authenticate.");
        }

        Manifest manifest;
        try
        {
            manifest = ManifestCodec.Decode(plaintext, Header.FormatMinor);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        if (!SameBytes(ManifestCodec.ComputeKeyBlockDigest(_headerBytes, _keyBlockBytes), manifest.KeyBlockDigest.Span))
        {
            throw Tampered("The manifest's key block digest does not match.");
        }

        return manifest;
    }

    private List<SealedObject> ReadObjects(FileReader reader, Manifest manifest)
    {
        var result = new List<SealedObject>(manifest.Objects.Count);
        foreach (var entry in manifest.Objects)
        {
            var sealedObject = reader.TryReadSealed(manifest: false, header =>
            {
                var span = header.Span;
                if (Id16.FromBytes(span[..16]) != entry.ObjectId || Id16.FromBytes(span.Slice(16, 16)) != entry.ChangeId)
                {
                    throw Tampered("An object is not the one the manifest lists at its position.");
                }
            }) ?? throw Tampered("An object listed in the manifest is missing.");

            if (!sealedObject.ComputeSealedDigest().AsSpan().SequenceEqual(entry.SealedDigest.Span))
            {
                throw Tampered("An object's digest does not match the manifest.");
            }

            CheckEpoch(sealedObject);
            result.Add(sealedObject);
        }

        if (!reader.AtEnd())
        {
            throw Tampered("Data follows the last object listed in the manifest.");
        }

        return result;
    }

    private void CheckEpoch(SealedObject sealedObject)
    {
        if (sealedObject.KeyBlockId != _keyBlock.KeyBlockId || sealedObject.Epoch != _keyBlock.Core.Epoch)
        {
            throw Tampered("An object was sealed under another key block.");
        }
    }

    private UnlockedVault Decode(VaultKeys keys, Manifest manifest, List<SealedObject> sealedObjects)
    {
        using var checker = new DerivedIdChecker(keys);
        var objects = new List<VaultObject>(sealedObjects.Count);
        var quarantined = new List<QuarantinedObject>();
        foreach (var sealedObject in sealedObjects)
        {
            if (!sealedObject.TryUnseal(keys, out var plaintext))
            {
                CryptographicOperations.ZeroMemory(plaintext);
                quarantined.Add(new QuarantinedObject(sealedObject.ObjectId, sealedObject.ChangeId, QuarantineReason.AuthenticationFailed, false)
                {
                    Sealed = sealedObject,
                });
                continue;
            }

            QuarantineReason? reason;
            VaultObject? decoded;
            try
            {
                reason = DecodeObject(sealedObject, plaintext, checker, RecordedDeviceCounter, out decoded);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            if (reason is { } failed)
            {
                quarantined.Add(new QuarantinedObject(sealedObject.ObjectId, sealedObject.ChangeId, failed, true) { Sealed = sealedObject });
            }
            else
            {
                objects.Add(decoded!);
            }
        }

        var recipients = CheckRecipients(objects);
        CheckReIdHistory(objects);
        var tree = UnlockedVault.BuildTree(objects);
        return new UnlockedVault(Header, _headerBytes, _keyBlockBytes, _keyBlock, KeyBlock, keys, manifest, sealedObjects, objects, quarantined, recipients, tree, _context);
    }

    private IReadOnlyList<RecipientInfo> CheckRecipients(List<VaultObject> objects)
    {
        // Valid Kind 8 objects carry the single derived identifier and the manifest has no duplicate identifiers, so at most one exists.
        var recipients = objects.FirstOrDefault(static o => o.Kind == ObjectKind.EpochRecipients)?.Body as EpochRecipientsBody
            ?? throw Corrupt("The file has no valid epoch-recipients object.");
        if (!SameBytes(recipients.CoreDigest.Span, _keyBlock.CoreDigest))
        {
            throw Tampered("The epoch recipients name another core.");
        }

        return RecipientBinding.Verify(_keyBlock.Core, recipients);
    }

    private void CheckReIdHistory(List<VaultObject> objects)
    {
        var reIdLinks = _keyBlock.Lineage.Where(static l => l.ReId).OrderBy(static l => l.Epoch).ToArray();
        var found = objects.FirstOrDefault(static o => o.Kind == ObjectKind.ReIdKeyHistory)?.Body as ReIdKeyHistoryBody;
        if (reIdLinks.Length == 0)
        {
            // Without re-ID epochs a history is optional, but its entries must still be exactly the re-ID epochs: none.
            if (found is { Entries.Count: > 0 })
            {
                throw Tampered("The re-ID key history lists epochs that did not re-ID the vault.");
            }

            return;
        }

        var history = found ?? throw Tampered("The lineage has re-ID epochs but the file has no valid re-ID key history.");
        if (history.Entries.Count != reIdLinks.Length)
        {
            throw Tampered("The re-ID key history does not list exactly the re-ID epochs.");
        }

        for (var i = 0; i < reIdLinks.Length; i++)
        {
            var entry = history.Entries[i];
            var link = reIdLinks[i];
            if (entry.Epoch != link.Epoch
                || link.IdKeyCommit is not { } commit
                || !SameBytes(KeyDerivation.IdKeyCommit(entry.IdKey.Span), commit))
            {
                throw Tampered("The re-ID key history does not match the lineage.");
            }
        }
    }

    /// <summary>
    /// Checks that objects of the derived-ID Kinds carry the identifier their Kind requires in the current epoch. It derives the
    /// ID key once and keeps it until it is disposed after decoding, and remembers the state identifier of each device.
    /// </summary>
    private sealed class DerivedIdChecker : IDisposable
    {
        private readonly SecretBuffer _idKey;
        private readonly Id16 _recipientsId;
        private readonly Id16 _historyId;
        private readonly Dictionary<Id16, byte> _shards;
        private readonly Dictionary<Id16, Id16> _stateIds = [];

        internal DerivedIdChecker(VaultKeys keys)
        {
            _idKey = keys.IdKey();
            _recipientsId = KeyDerivation.DerivedId(_idKey.Span, DerivedIdLabels.EpochRecipients);
            _historyId = KeyDerivation.DerivedId(_idKey.Span, DerivedIdLabels.ReIdKeyHistory);
            _shards = Enumerable.Range(0, 256).ToDictionary(s => KeyDerivation.DerivedId(_idKey.Span, DerivedIdLabels.DeletedShard((byte)s)), static s => (byte)s);
        }

        /// <summary>Wipes the ID key.</summary>
        public void Dispose() => _idKey.Dispose();

        /// <summary>
        /// Tells whether an object of another Kind sits at a derived identifier: the epoch recipients, the re-ID key history, a
        /// deleted-set shard, or the device state of the device named in its own ObjectInfo. Derived identifiers accept only
        /// their own Kind.
        /// </summary>
        internal bool IsForeignAtDerivedId(Id16 objectId, ObjectInfo info)
        {
            var required = objectId == _recipientsId ? ObjectKind.EpochRecipients
                : objectId == _historyId ? ObjectKind.ReIdKeyHistory
                : _shards.ContainsKey(objectId) ? ObjectKind.DeletedSetShard
                : objectId == StateId(info.DeviceId) ? ObjectKind.DeviceState
                : (ObjectKind?)null;
            return required is { } kind && kind != info.Kind;
        }

        internal bool HasRequiredId(Id16 objectId, ObjectInfo info, IObjectBody body) => info.Kind switch
        {
            ObjectKind.DeletedSetShard => IsShardId(objectId, (DeletedSetShardBody)body),
            ObjectKind.DeviceState => objectId == StateId(info.DeviceId),
            ObjectKind.EpochRecipients => objectId == _recipientsId,
            ObjectKind.ReIdKeyHistory => objectId == _historyId,
            _ => true,
        };

        private Id16 StateId(Id16 deviceId)
        {
            if (!_stateIds.TryGetValue(deviceId, out var id))
            {
                id = KeyDerivation.DerivedId(_idKey.Span, DerivedIdLabels.DeviceState(deviceId));
                _stateIds.Add(deviceId, id);
            }

            return id;
        }

        private bool IsShardId(Id16 objectId, DeletedSetShardBody shard)
        {
            return _shards.TryGetValue(objectId, out var s) && shard.Entries.All(e => FirstByte(e.ObjectId) == s);
        }
    }
}
