// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Text;

using System.Text;
using KeyLord.Format.Text;
using Xunit;

public class HintTextTests
{
    [Fact]
    public void Hint_NullOrEmpty_Ok()
    {
        Assert.Equal(HintCheck.Ok, HintText.Check(null, "correct horse"));
        Assert.Equal(HintCheck.Ok, HintText.Check(string.Empty, "correct horse"));
    }

    [Fact]
    public void Hint_UnrelatedText_Ok()
    {
        Assert.Equal(HintCheck.Ok, HintText.Check("first pet", "correct horse"));
    }

    [Fact]
    public void Hint_129Runes_TooLong()
    {
        Assert.Equal(HintCheck.TooLong, HintText.Check(new string('x', 129), "correct horse"));
        Assert.Equal(HintCheck.Ok, HintText.Check(new string('x', 128), "correct horse"));
    }

    [Fact]
    public void Hint_128Emoji_Ok()
    {
        var hint = string.Concat(Enumerable.Repeat("\U0001F600", 128));
        Assert.Equal(256, hint.Length);
        Assert.Equal(HintCheck.Ok, HintText.Check(hint, "correct horse"));
        Assert.Equal(HintCheck.TooLong, HintText.Check(hint + "\U0001F600", "correct horse"));
    }

    [Fact]
    public void Hint_NewLine_MultiLine()
    {
        Assert.Equal(HintCheck.MultiLine, HintText.Check("a\nb", "correct horse"));
        Assert.Equal(HintCheck.MultiLine, HintText.Check("a\rb", "correct horse"));
    }

    [Theory]
    [InlineData("a\u202Eb")]
    [InlineData("a\u200Db")]
    [InlineData("a\u0007b")]
    public void Hint_Forbidden(string hint)
    {
        Assert.Equal(HintCheck.ForbiddenCharacter, HintText.Check(hint, "correct horse"));
    }

    [Theory]
    [InlineData("a\u2028b")]
    [InlineData("a\u2029b")]
    public void Hint_LineOrParagraphSeparator_MultiLine(string hint)
    {
        Assert.Equal(HintCheck.MultiLine, HintText.Check(hint, "correct horse"));
    }

    [Fact]
    public void Hint_EditDistanceBoundary_TwoIsSimilar_ThreeIsNot()
    {
        // No run of four shared characters in any case, so only the distance rule decides.
        Assert.Equal(HintCheck.TooSimilarToPassphrase, HintText.Check("abXdeYg", "abcdefg"));
        Assert.Equal(HintCheck.Ok, HintText.Check("aXcYeZg", "abcdefg"));
        Assert.Equal(HintCheck.TooSimilarToPassphrase, HintText.Check("ABXDEYG", "abcdefg"));
    }

    [Fact]
    public void Hint_SharedFourRuneSubstring_TooSimilar()
    {
        Assert.Equal(HintCheck.TooSimilarToPassphrase, HintText.Check("my HORSE", "correct horse"));
    }

    [Fact]
    public void Hint_SharedThreeRuneSubstring_Ok()
    {
        Assert.Equal(HintCheck.Ok, HintText.Check("a-hor-b", "correct horse"));
    }

    [Fact]
    public void Hint_NearPassphrase_TooSimilar()
    {
        Assert.Equal(HintCheck.TooSimilarToPassphrase, HintText.Check("abc", "abd"));
    }

    [Fact]
    public void Hint_NearReversedPassphrase_TooSimilar()
    {
        Assert.Equal(HintCheck.TooSimilarToPassphrase, HintText.Check("hgfedcbX", "abcdefgh"));
    }

    [Fact]
    public void Hint_FullwidthDigits_FoldedByNfkc_TooSimilar()
    {
        Assert.Equal(HintCheck.TooSimilarToPassphrase, HintText.Check("\uFF11\uFF12\uFF13\uFF14", "pass1234"));
    }

    [Fact]
    public void ForDisplay_StripsCcCfBidi()
    {
        Assert.Equal("ab", HintText.ForDisplay("a\u202E\u0007b\u200E"));
        Assert.Equal("ab", DisplayText.StripUnsafe("a\u061C\u2066\u2069b"));
    }

    [Fact]
    public void IsUnsafe_ClassifiesRunes()
    {
        Assert.True(DisplayText.IsUnsafe(new Rune(0x202E)));
        Assert.True(DisplayText.IsUnsafe(new Rune(0x0007)));
        Assert.True(DisplayText.IsUnsafe(new Rune(0x200D)));
        Assert.False(DisplayText.IsUnsafe(new Rune('a')));
        Assert.False(DisplayText.IsUnsafe(new Rune(0x1F600)));
    }
}
