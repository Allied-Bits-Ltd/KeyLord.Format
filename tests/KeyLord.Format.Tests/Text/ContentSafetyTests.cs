// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.Text;

using KeyLord.Format.Text;
using Xunit;

public class ContentSafetyTests
{
    public static TheoryData<string, string> FileNameCases => new()
    {
        { "..\\x", "x" },
        { "../../etc/passwd", "passwd" },
        { "CON", "_CON" },
        { "con.txt", "_con.txt" },
        { "C:evil.exe", "evil.exe" },
        { "report.pdf:hidden", "report.pdf" },
        { "a\u202Etxt.exe", "atxt.exe" },
        { "..", "attachment" },
    };

    [Theory]
    [MemberData(nameof(FileNameCases))]
    public void SanitizeFileName(string input, string expected)
    {
        Assert.Equal(expected, ContentSafety.SanitizeFileName(input));
    }

    [Theory]
    [InlineData("COM1", "_COM1")]
    [InlineData("lpt9.log", "_lpt9.log")]
    [InlineData("nul.tar.gz", "_nul.tar.gz")]
    [InlineData("console.txt", "console.txt")]
    [InlineData("COM0", "COM0")]
    [InlineData("  report. ", "report")]
    [InlineData("dir/", "attachment")]
    [InlineData("", "attachment")]
    public void SanitizeFileName_MoreCases(string input, string expected)
    {
        Assert.Equal(expected, ContentSafety.SanitizeFileName(input));
    }

    [Theory]
    [InlineData("https://x", UrlAction.OpenDirectly)]
    [InlineData("HTTP://x", UrlAction.OpenDirectly)]
    [InlineData("file:///c:/x", UrlAction.ConfirmFirst)]
    [InlineData("ms-msdt:/id PCWDiagnostic", UrlAction.ConfirmFirst)]
    [InlineData("javascript:alert(1)", UrlAction.ConfirmFirst)]
    [InlineData(@"\\server\share", UrlAction.ConfirmFirst)]
    [InlineData("search-ms:query", UrlAction.ConfirmFirst)]
    [InlineData("not a uri", UrlAction.ConfirmFirst)]
    public void ClassifyUrl(string uri, UrlAction expected)
    {
        Assert.Equal(expected, ContentSafety.ClassifyUrl(uri));
    }
}
