// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects;

using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tlv;

/// <content>The bodies of the Kinds whose object identifier is derived: deleted-set shards, device states, epoch recipients and the re-identification key history.</content>
public static partial class BodyCodec
{
    private const ushort EntryTag = 0x0001;
    private const ushort ShardObjectIdTag = 0x0001;
    private const ushort ShardFinalChangeTag = 0x0002;
    private const ushort ShardDeletedAtTag = 0x0003;
    private const ushort CounterTag = 0x0001;
    private const ushort StateEpochTag = 0x0002;
    private const ushort HeadsDigestTag = 0x0003;
    private const ushort ObjectCountTag = 0x0004;
    private const ushort SavedAtTag = 0x0005;
    private const ushort MergedTag = 0x0006;
    private const ushort IntroducedTag = 0x0008;
    private const ushort IntroducedTruncatedTag = 0x0009;
    private const ushort DeviceLabelTag = 0x800A;
    private const ushort MergedDeviceIdTag = 0x0001;
    private const ushort MergedCounterTag = 0x0002;
    private const ushort PairObjectTag = 0x0001;
    private const ushort PairChangeTag = 0x0002;
    private const ushort CoreDigestTag = 0x0001;
    private const ushort RecipientTag = 0x0002;
    private const ushort RecipientSlotIdTag = 0x0001;
    private const ushort RecipientLabelTag = 0x0002;
    private const ushort CertificateTag = 0x0003;
    private const ushort PublicKeyTag = 0x0004;
    private const ushort PgpPublicKeyTag = 0x0005;
    private const ushort DeviceCreatedTag = 0x8006;
    private const ushort HistoryEpochTag = 0x0001;
    private const ushort HistoryIdKeyTag = 0x0002;

    private static readonly ushort[] EntryOnlyTags = [EntryTag];
    private static readonly ushort[] ShardEntryTags = [ShardObjectIdTag, ShardFinalChangeTag, ShardDeletedAtTag];
    private static readonly ushort[] DeviceStateTags =
        [CounterTag, StateEpochTag, HeadsDigestTag, ObjectCountTag, SavedAtTag, MergedTag, IntroducedTag, IntroducedTruncatedTag, DeviceLabelTag];

    private static readonly ushort[] MergedEntryTags = [MergedDeviceIdTag, MergedCounterTag];
    private static readonly ushort[] PairTags = [PairObjectTag, PairChangeTag];
    private static readonly ushort[] RecipientsTags = [CoreDigestTag, RecipientTag];
    private static readonly ushort[] RecipientEntryTags =
        [RecipientSlotIdTag, RecipientLabelTag, CertificateTag, PublicKeyTag, PgpPublicKeyTag, DeviceCreatedTag];

    private static readonly ushort[] HistoryEntryTags = [HistoryEpochTag, HistoryIdKeyTag];

    private static DeletedSetShardBody DecodeShard(IReadOnlyList<TlvElement> children)
    {
        var entries = children
            .Where(static c => c.Tag == EntryTag)
            .Select(static c => new DeletedEntry(
                First(c.Children, ShardObjectIdTag)!.AsId(),
                First(c.Children, ShardFinalChangeTag)!.AsId(),
                First(c.Children, ShardDeletedAtTag)!.AsTimestamp())
            {
                UnknownElements = UnknownOf(c.Children, ShardEntryTags),
            })
            .ToArray();
        RequireStrictlyAscending(entries, static e => e.ObjectId);
        return new DeletedSetShardBody(entries)
        {
            UnknownElements = UnknownOf(children, EntryOnlyTags),
        };
    }

    private static DeviceStateBody DecodeDeviceState(IReadOnlyList<TlvElement> children)
    {
        var merged = First(children, MergedTag);
        var introduced = First(children, IntroducedTag);
        var mergedEntries = merged is null ? [] : DecodeMerged(merged);
        var introducedPairs = introduced is null ? [] : DecodeIntroduced(introduced);
        return new DeviceStateBody(
            First(children, CounterTag)!.AsInt64(),
            First(children, StateEpochTag)!.AsInt64(),
            First(children, HeadsDigestTag)!.AsBytes().ToArray(),
            First(children, ObjectCountTag)!.AsInt64(),
            First(children, SavedAtTag)!.AsTimestamp(),
            mergedEntries,
            introducedPairs,
            First(children, IntroducedTruncatedTag)?.AsBool() ?? false,
            First(children, DeviceLabelTag)?.AsString())
        {
            UnknownElements = UnknownOf(children, DeviceStateTags),
        };
    }

    private static MergedEntry[] DecodeMerged(TlvElement container)
    {
        var entries = container.Children
            .Where(static c => c.Tag == EntryTag)
            .Select(static c => new MergedEntry(
                First(c.Children, MergedDeviceIdTag)!.AsId(),
                First(c.Children, MergedCounterTag)!.AsInt64())
            {
                UnknownElements = UnknownOf(c.Children, MergedEntryTags),
            })
            .ToArray();
        RequireStrictlyAscending(entries, static e => e.DeviceId);
        return entries;
    }

    private static IntroducedPair[] DecodeIntroduced(TlvElement container) =>
        container.Children
            .Where(static c => c.Tag == EntryTag)
            .Select(static c => new IntroducedPair(
                First(c.Children, PairObjectTag)!.AsId(),
                First(c.Children, PairChangeTag)!.AsId())
            {
                UnknownElements = UnknownOf(c.Children, PairTags),
            })
            .ToArray();

    private static EpochRecipientsBody DecodeRecipients(IReadOnlyList<TlvElement> children)
    {
        var recipients = children.Where(static c => c.Tag == RecipientTag).Select(static c => DecodeRecipient(c)).ToArray();
        RequireStrictlyAscending(recipients, static r => r.SlotId);
        return new EpochRecipientsBody(First(children, CoreDigestTag)!.AsBytes().ToArray(), recipients)
        {
            UnknownElements = UnknownOf(children, RecipientsTags),
        };
    }

    private static RecipientEntry DecodeRecipient(TlvElement element)
    {
        var certificate = First(element.Children, CertificateTag);
        var publicKey = First(element.Children, PublicKeyTag);
        var pgp = First(element.Children, PgpPublicKeyTag);
        if (element.Children.Count(static c => c.Tag is CertificateTag or PublicKeyTag or PgpPublicKeyTag) > 1)
        {
            throw Corrupt();
        }

        return new RecipientEntry(
            First(element.Children, RecipientSlotIdTag)!.AsId(),
            First(element.Children, RecipientLabelTag)?.AsString(),
            OptionalBytes(certificate),
            OptionalBytes(publicKey),
            First(element.Children, DeviceCreatedTag)?.AsTimestamp(),
            OptionalBytes(pgp))
        {
            UnknownElements = UnknownOf(element.Children, RecipientEntryTags),
        };
    }

    private static ReIdKeyHistoryBody DecodeReIdHistory(IReadOnlyList<TlvElement> children) =>
        new(
            children
                .Where(static c => c.Tag == EntryTag)
                .Select(static c => DecodeReIdEntry(c))
                .ToArray())
        {
            UnknownElements = UnknownOf(children, EntryOnlyTags),
        };

    private static ReIdKeyEntry DecodeReIdEntry(TlvElement element)
    {
        var epoch = First(element.Children, HistoryEpochTag)!.AsInt64();
        if (epoch is < 1 or > FormatLimits.MaxEpoch)
        {
            throw Corrupt();
        }

        return new ReIdKeyEntry((uint)epoch, First(element.Children, HistoryIdKeyTag)!.AsBytes().ToArray())
        {
            UnknownElements = UnknownOf(element.Children, HistoryEntryTags),
        };
    }

    private static TlvElement EncodeShard(DeletedSetShardBody shard)
    {
        ArgumentNullException.ThrowIfNull(shard.Entries);
        var children = new List<TlvElement>();
        foreach (var entry in shard.Entries.OrderBy(static e => e.ObjectId))
        {
            var parts = new List<TlvElement>
            {
                TlvElement.OfId(ShardObjectIdTag, TlvType.ObjectRef, entry.ObjectId),
                TlvElement.OfId(ShardFinalChangeTag, TlvType.ChangeRef, entry.FinalChangeId),
                TlvElement.OfTimestamp(ShardDeletedAtTag, entry.DeletedAt),
            };
            parts.AddRange(Extra(entry.UnknownElements));
            children.Add(TlvElement.OfContainer(EntryTag, parts));
        }

        children.AddRange(Extra(shard.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeDeviceState(DeviceStateBody state)
    {
        ArgumentNullException.ThrowIfNull(state.Merged);
        ArgumentNullException.ThrowIfNull(state.Introduced);
        RequireLength(state.HeadsDigest, nameof(state));
        if (state.Introduced.Count > FormatLimits.MaxIntroducedPairs)
        {
            throw new ArgumentException("A device state lists too many introduced pairs.", nameof(state));
        }

        var children = new List<TlvElement>
        {
            TlvElement.OfInt64(CounterTag, state.Counter),
            TlvElement.OfInt64(StateEpochTag, state.Epoch),
            TlvElement.OfBytes(HeadsDigestTag, state.HeadsDigest),
            TlvElement.OfInt64(ObjectCountTag, state.ObjectCount),
            TlvElement.OfTimestamp(SavedAtTag, state.SavedAt),
        };
        if (state.Merged.Count > 0)
        {
            var entries = new List<TlvElement>();
            foreach (var merged in state.Merged.OrderBy(static m => m.DeviceId))
            {
                var parts = new List<TlvElement>
                {
                    TlvElement.OfId(MergedDeviceIdTag, TlvType.Uuid, merged.DeviceId),
                    TlvElement.OfInt64(MergedCounterTag, merged.Counter),
                };
                parts.AddRange(Extra(merged.UnknownElements));
                entries.Add(TlvElement.OfContainer(EntryTag, parts));
            }

            children.Add(TlvElement.OfContainer(MergedTag, entries));
        }

        if (state.Introduced.Count > 0)
        {
            var entries = new List<TlvElement>();
            foreach (var pair in state.Introduced)
            {
                var parts = new List<TlvElement>
                {
                    TlvElement.OfId(PairObjectTag, TlvType.ObjectRef, pair.Object),
                    TlvElement.OfId(PairChangeTag, TlvType.ChangeRef, pair.Change),
                };
                parts.AddRange(Extra(pair.UnknownElements));
                entries.Add(TlvElement.OfContainer(EntryTag, parts));
            }

            children.Add(TlvElement.OfContainer(IntroducedTag, entries));
        }

        if (state.IntroducedTruncated)
        {
            children.Add(TlvElement.OfBool(IntroducedTruncatedTag, true));
        }

        AddOptionalString(children, DeviceLabelTag, state.DeviceLabel, FormatLimits.MaxStringLength);
        children.AddRange(Extra(state.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeRecipients(EpochRecipientsBody body)
    {
        ArgumentNullException.ThrowIfNull(body.Recipients);
        RequireLength(body.CoreDigest, nameof(body));
        var children = new List<TlvElement> { TlvElement.OfBytes(CoreDigestTag, body.CoreDigest) };
        foreach (var entry in body.Recipients.OrderBy(static r => r.SlotId))
        {
            children.Add(EncodeRecipient(entry));
        }

        children.AddRange(Extra(body.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    private static TlvElement EncodeRecipient(RecipientEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var present = (entry.Certificate is null ? 0 : 1) + (entry.PublicKey is null ? 0 : 1) + (entry.PgpPublicKey is null ? 0 : 1);
        if (present > 1)
        {
            throw new ArgumentException("A recipient carries more than one kind of key material.", nameof(entry));
        }

        var parts = new List<TlvElement> { TlvElement.OfId(RecipientSlotIdTag, TlvType.Uuid, entry.SlotId) };
        AddOptionalString(parts, RecipientLabelTag, entry.Label, FormatLimits.MaxStringLength);
        if (entry.Certificate is { } certificate)
        {
            parts.Add(LimitedBytes(CertificateTag, certificate, FormatLimits.MaxCertificateLength));
        }

        if (entry.PublicKey is { } publicKey)
        {
            parts.Add(LimitedBytes(PublicKeyTag, publicKey, FormatLimits.MaxCertificateLength));
        }

        if (entry.PgpPublicKey is { } pgp)
        {
            parts.Add(LimitedBytes(PgpPublicKeyTag, pgp, FormatLimits.MaxPgpPublicKeyLength));
        }

        if (entry.DeviceCreated is { } created)
        {
            parts.Add(TlvElement.OfTimestamp(DeviceCreatedTag, created));
        }

        parts.AddRange(Extra(entry.UnknownElements));
        return TlvElement.OfContainer(RecipientTag, parts);
    }

    private static TlvElement EncodeReIdHistory(ReIdKeyHistoryBody history)
    {
        ArgumentNullException.ThrowIfNull(history.Entries);
        var children = new List<TlvElement>();
        foreach (var entry in history.Entries.OrderBy(static e => e.Epoch))
        {
            if (entry.Epoch == 0)
            {
                throw new ArgumentException("Epochs start at 1.", nameof(history));
            }

            RequireLength(entry.IdKey, nameof(history));
            var parts = new List<TlvElement>
            {
                TlvElement.OfInt64(HistoryEpochTag, entry.Epoch),
                TlvElement.OfBytes(HistoryIdKeyTag, entry.IdKey),
            };
            parts.AddRange(Extra(entry.UnknownElements));
            children.Add(TlvElement.OfContainer(EntryTag, parts));
        }

        children.AddRange(Extra(history.UnknownElements));
        return TlvElement.OfContainer(BodyTag, children);
    }

    /// <summary>Requires keyed entries to be sorted by their raw identifier with no duplicates.</summary>
    private static void RequireStrictlyAscending<T>(T[] entries, Func<T, Id16> key)
    {
        for (var i = 1; i < entries.Length; i++)
        {
            if (key(entries[i]).CompareTo(key(entries[i - 1])) <= 0)
            {
                throw Corrupt();
            }
        }
    }

    private static ReadOnlyMemory<byte>? OptionalBytes(TlvElement? element) =>
        element is null ? default(ReadOnlyMemory<byte>?) : element.AsBytes().ToArray();

    private static TlvElement LimitedBytes(ushort tag, ReadOnlyMemory<byte> value, int maxBytes)
    {
        if (value.Length > maxBytes)
        {
            throw new ArgumentException("A byte value is too long.", nameof(value));
        }

        return TlvElement.OfBytes(tag, value);
    }

    private static void RequireLength(ReadOnlyMemory<byte> value, string paramName)
    {
        if (value.Length != Sha256Length)
        {
            throw new ArgumentException("A digest or key is not 32 bytes.", paramName);
        }
    }
}
