// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using KeyLord.Format.Crypto;
using KeyLord.Format.Tests.TestSupport;
using Xunit;

public class VaultKeysTests
{
    private static readonly Id16 VaultId = Id16.Parse("11111111-2222-4333-8444-555555555555");
    private static readonly Id16 ObjectId = Id16.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    private static readonly Id16 ChangeId = Id16.Parse("01234567-89ab-4def-8123-456789abcdef");
    private static readonly byte[] VdkBytes = TestBytes.Seq(50, 32);

    [Fact]
    public void VaultKeys_ObjectKey_EqualsKeyDerivationForBoundEpoch()
    {
        using var keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(VdkBytes), VaultId, 7);
        using var actual = keys.ObjectKey(ObjectId, ChangeId);
        using var expected = KeyDerivation.ObjectKey(VdkBytes, VaultId, 7, ObjectId, ChangeId);
        Assert.Equal(expected.Span.ToArray(), actual.Span.ToArray());
        Assert.Equal(VaultId, keys.VaultId);
        Assert.Equal(7u, keys.Epoch);
        using var epochKey = EpochKeyPair.Derive(VdkBytes, VaultId, 7);
        Assert.Equal(epochKey.PublicKey, keys.EpochKey.PublicKey);
    }

    [Fact]
    public void VaultKeys_IdKeyAndConflictKey_UseBoundEpoch()
    {
        using var keys = VaultKeys.FromVdk(SecretBuffer.CopyOf(VdkBytes), VaultId, 9);
        using var idKey = keys.IdKey();
        using var conflictKey = keys.ConflictKey();
        using var expectedIdKey = KeyDerivation.IdKey(VdkBytes, VaultId, 9);
        using var expectedConflictKey = KeyDerivation.ConflictKey(VdkBytes, VaultId, 9);
        Assert.Equal(expectedIdKey.Span.ToArray(), idKey.Span.ToArray());
        Assert.Equal(expectedConflictKey.Span.ToArray(), conflictKey.Span.ToArray());
        Assert.Equal(KeyDerivation.DerivedId(expectedIdKey.Span, DerivedIdLabels.EpochRecipients), keys.DerivedId(DerivedIdLabels.EpochRecipients));
    }

    [Fact]
    public void VaultKeys_Dispose_WipesVdk()
    {
        var vdk = SecretBuffer.CopyOf(VdkBytes);
        var keys = VaultKeys.FromVdk(vdk, VaultId, 7);
        var epochKey = keys.EpochKey;
        keys.Dispose();
        Assert.Throws<ObjectDisposedException>(() => vdk.Span.ToArray());
        Assert.Throws<ObjectDisposedException>(() => epochKey.Sign("x"u8.ToArray(), new DeterministicRandom("disposed")));
    }

    [Fact]
    public void VaultKeys_FromVdk_RejectsBadInputAndDisposesVdk()
    {
        var vdk = SecretBuffer.Allocate(31);
        Assert.Throws<ArgumentException>(() => VaultKeys.FromVdk(vdk, VaultId, 7));
        Assert.Throws<ObjectDisposedException>(() => vdk.Span.ToArray());
        var vdk2 = SecretBuffer.Allocate(32);
        Assert.Throws<ArgumentOutOfRangeException>(() => VaultKeys.FromVdk(vdk2, VaultId, 0));
        Assert.Throws<ObjectDisposedException>(() => vdk2.Span.ToArray());
    }
}
