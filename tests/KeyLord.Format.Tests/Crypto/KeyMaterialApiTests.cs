// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Crypto;

using System.Reflection;
using KeyLord.Format.Crypto;
using KeyLord.Format.KeyBlocks;
using Xunit;

public class KeyMaterialApiTests
{
    [Theory]
    [InlineData(typeof(KeyDerivation))]
    [InlineData(typeof(EpochKeyPair))]
    [InlineData(typeof(DerivedIdLabels))]
    public void KeyMaterialTypes_AreNotPublic(Type type)
        => Assert.False(type.IsVisible);

    [Fact]
    public void PassphraseSlot_DoesNotHandOutTheVaultDataKey()
        => Assert.DoesNotContain(
            typeof(PassphraseSlot).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static),
            static m => m.Name == nameof(PassphraseSlot.TryUnwrapVdk));
}
