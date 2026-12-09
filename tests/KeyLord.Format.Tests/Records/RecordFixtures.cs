// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Records;

using System.Collections.Concurrent;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using KeyLord.Format.Objects.Bodies;
using KeyLord.Format.Tests.TestSupport;
using KeyLord.Format.Vaults;

internal static class RecordFixtures
{
    public static readonly VaultTimestamp Created = new(1_700_000_000_000L);

    private static readonly ConcurrentDictionary<string, byte[]> KdfCache = new(StringComparer.Ordinal);

    public static RecordBody SshRecord(params FieldValue[] keys) =>
        new("server", Created, Created, null, "kl.ssh_key", null, keys.Select(static k => new RecordField("ssh_key", k)).ToArray(), [], null, null, []);

    public static UnlockedVault Open(byte[] file)
    {
        var locked = VaultFile.ReadLocked(new MemoryStream(file), TestVaults.Context("record tests"));
        var slot = locked.KeyBlock.Slots.First(static s => s.IsUsable).SlotId;
        return locked.UnlockWithPassphrase(slot, TestVaults.Passphrase, CachedKdf);
    }

    private static SecretBuffer CachedKdf(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, KdfParameters p, int tagLength)
    {
        var key = string.Join('|', Convert.ToHexString(password), Convert.ToHexString(salt), p.ToString(), tagLength.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (!KdfCache.TryGetValue(key, out var value))
        {
            using var derived = Argon2id.Derive(password, salt, p, tagLength);
            value = KdfCache.GetOrAdd(key, derived.Span.ToArray());
        }

        return SecretBuffer.CopyOf(value);
    }
}
