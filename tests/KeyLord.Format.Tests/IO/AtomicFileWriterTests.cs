// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tests.IO;

using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using KeyLord.Format.IO;
using Xunit;

public sealed class AtomicFileWriterTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "klf-atomic-" + Guid.NewGuid().ToString("N"));

    public AtomicFileWriterTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            foreach (var file in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }

            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public void Write_NewTarget_Created()
    {
        var target = Path.Combine(_dir, "v.klv");

        AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 }));

        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void Write_ExistingTarget_Replaced()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 9, 9, 9, 9, 9 });

        AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 }));

        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void Write_CallbackThrows_TargetUnchanged_NoTempLeft()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        Assert.Throws<InvalidOperationException>(() => AtomicFileWriter.Write(target, s =>
        {
            s.Write(new byte[] { 1, 2, 3 });
            throw new InvalidOperationException("boom");
        }));

        Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void Write_TargetLockedOrDirectoryReadOnly_TargetUnchanged_NoTempLeft()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        if (OperatingSystem.IsWindows())
        {
            WindowsLockedChecks(target);
        }
        else
        {
            Assert.SkipWhen(IsRootUser(), "Directory permissions do not bind the superuser.");

            File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            try
            {
                var ex = Record.Exception(() => AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 })));
                Assert.True(ex is IOException or UnauthorizedAccessException, ex?.ToString() ?? "no exception");
            }
            finally
            {
                File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
            Assert.Empty(TempFiles());
        }
    }

    [Fact]
    public void Write_BackupPath_HoldsPreviousContent()
    {
        var target = Path.Combine(_dir, "v.klv");
        var backup = Path.Combine(_dir, "v.klv.bak");
        File.WriteAllBytes(target, new byte[] { 5, 5 });

        AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 }), new AtomicWriteOptions(BackupPath: backup));

        Assert.Equal(new byte[] { 5, 5 }, File.ReadAllBytes(backup));
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(target));
    }

    [Fact]
    public void Write_BackupPath_NewTarget_NoBackup()
    {
        var target = Path.Combine(_dir, "v.klv");
        var backup = Path.Combine(_dir, "v.klv.bak");

        AtomicFileWriter.Write(target, s => s.WriteByte(1), new AtomicWriteOptions(BackupPath: backup));

        Assert.False(File.Exists(backup));
    }

    [Fact]
    public void Write_ThroughSymlink_ReplacesRealFileAndKeepsLink()
    {
        var real = Path.Combine(_dir, "real.klv");
        var link = Path.Combine(_dir, "link.klv");
        File.WriteAllBytes(real, new byte[] { 5, 5 });
        try
        {
            File.CreateSymbolicLink(link, real);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Assert.Skip("A symbolic link cannot be created here: " + ex.Message);
        }

        AtomicFileWriter.Write(link, s => s.Write(new byte[] { 1, 2, 3 }));

        Assert.NotNull(new FileInfo(link).LinkTarget);
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(real));
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(link));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void Write_Unix_TargetMode0600()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permission bits only.");
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 5, 5 });
        File.SetUnixFileMode(target, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 }));

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(target));
    }

    [Fact]
    public void Write_Windows_CopiesTargetDacl()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows DACLs only.");
        WindowsDaclCheck();
    }

    [Fact]
    public void Write_ReplaceNotSupported_NoFallback_IOException_TargetUnchanged_NoTempLeft()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        var ex = Assert.Throws<IOException>(() => AtomicFileWriter.Write(
            target,
            s => s.Write(new byte[] { 1, 2, 3 }),
            options: null,
            replace: static (_, _) => throw AtomicFileWriter.ReplaceNotSupported()));

        Assert.Contains("atomic", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void Write_ReplaceNotSupported_WithFallback_CopiesAndVerifies()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        AtomicFileWriter.Write(
            target,
            s => s.Write(new byte[] { 1, 2, 3 }),
            new AtomicWriteOptions(AllowNonAtomicFallback: true),
            static (_, _) => throw AtomicFileWriter.ReplaceNotSupported());

        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void Write_Fallback_CopyThrowsMidway_RecoveredFileKeptWithFullContent()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        var ex = Assert.Throws<IOException>(() => AtomicFileWriter.Write(
            target,
            s => s.Write(new byte[] { 1, 2, 3 }),
            new AtomicWriteOptions(AllowNonAtomicFallback: true),
            static (_, _) => throw AtomicFileWriter.ReplaceNotSupported(),
            static (_, t) =>
            {
                File.WriteAllBytes(t, new byte[] { 1 });
                throw new IOException("disk full");
            }));

        AssertRecovered(ex, new byte[] { 1, 2, 3 });
    }

    [Fact]
    public void Write_Fallback_VerificationMismatch_RecoveredFileKeptWithFullContent()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        var ex = Assert.Throws<IOException>(() => AtomicFileWriter.Write(
            target,
            s => s.Write(new byte[] { 1, 2, 3 }),
            new AtomicWriteOptions(AllowNonAtomicFallback: true),
            static (_, _) => throw AtomicFileWriter.ReplaceNotSupported(),
            static (_, t) => File.WriteAllBytes(t, new byte[] { 1, 2, 4 })));

        AssertRecovered(ex, new byte[] { 1, 2, 3 });
    }

    [Fact]
    public void DeleteLeftoverTempFiles_KeepsRecoveredFiles()
    {
        var target = Path.Combine(_dir, "v.klv");
        var recovered = Path.Combine(_dir, "v.klv.recovered-0123456789abcdef");
        File.WriteAllBytes(recovered, new byte[] { 1 });

        Assert.Equal(0, AtomicFileWriter.DeleteLeftoverTempFiles(target));
        Assert.True(File.Exists(recovered));
    }

    [Fact]
    public void Write_ReplaceFailsOtherwise_FallbackNotUsed()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 7, 7, 7 });

        Assert.Throws<IOException>(() => AtomicFileWriter.Write(
            target,
            s => s.Write(new byte[] { 1, 2, 3 }),
            new AtomicWriteOptions(AllowNonAtomicFallback: true),
            static (_, _) => throw new IOException("sharing violation")));

        Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [Fact]
    public void DeleteLeftoverTempFiles_OnlyOwnTempFiles()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(Path.Combine(_dir, "v.klv.tmp-0123456789abcdef"), new byte[] { 1 });
        File.WriteAllBytes(Path.Combine(_dir, "other.klv.tmp-x"), new byte[] { 1 });
        File.WriteAllBytes(Path.Combine(_dir, "v.klv.bak"), new byte[] { 1 });

        var deleted = AtomicFileWriter.DeleteLeftoverTempFiles(target);

        Assert.Equal(1, deleted);
        Assert.False(File.Exists(Path.Combine(_dir, "v.klv.tmp-0123456789abcdef")));
        Assert.True(File.Exists(Path.Combine(_dir, "other.klv.tmp-x")));
        Assert.True(File.Exists(Path.Combine(_dir, "v.klv.bak")));
    }

    [Fact]
    public void DeleteLeftoverTempFiles_MissingDirectory_ReturnsZero()
    {
        Assert.Equal(0, AtomicFileWriter.DeleteLeftoverTempFiles(Path.Combine(_dir, "nope", "v.klv")));
    }

    private static bool IsRootUser()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("id", "-u") { RedirectStandardOutput = true });
            return p!.StandardOutput.ReadToEnd().Trim() == "0";
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string[] Describe(FileSecurity security) =>
        security.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => $"{r.IdentityReference.Value}|{(int)r.FileSystemRights}|{r.AccessControlType}|{r.IsInherited}|{(int)r.InheritanceFlags}")
            .OrderBy(s => s, StringComparer.Ordinal)
            .ToArray();

    private void AssertRecovered(IOException ex, byte[] expected)
    {
        Assert.Contains("partially written", ex.Message, StringComparison.Ordinal);
        var recovered = Assert.Single(Directory.GetFiles(_dir, "*.recovered-*"));
        Assert.Contains(recovered, ex.Message, StringComparison.Ordinal);
        Assert.Equal(expected, File.ReadAllBytes(recovered));
        Assert.Empty(TempFiles());
    }

    private string[] TempFiles() => Directory.GetFiles(_dir, "*" + AtomicFileWriter.TempInfix + "*");

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void WindowsLockedChecks(string target)
    {
        // Another process holds the target open without sharing.
        using (new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var ex = Record.Exception(() => AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 })));
            Assert.True(ex is IOException or UnauthorizedAccessException, ex?.ToString() ?? "no exception");
        }

        Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());

        // The target is read-only.
        File.SetAttributes(target, FileAttributes.ReadOnly);
        var ex2 = Record.Exception(() => AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 })));
        Assert.True(ex2 is IOException or UnauthorizedAccessException, ex2?.ToString() ?? "no exception");
        Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
        File.SetAttributes(target, FileAttributes.Normal);

        // The folder denies creating files.
        var dirInfo = new DirectoryInfo(_dir);
        var me = WindowsIdentity.GetCurrent().User!;
        var deny = new FileSystemAccessRule(me, FileSystemRights.CreateFiles, AccessControlType.Deny);
        var security = dirInfo.GetAccessControl();
        security.AddAccessRule(deny);
        dirInfo.SetAccessControl(security);
        try
        {
            var ex3 = Record.Exception(() => AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 })));
            Assert.True(ex3 is IOException or UnauthorizedAccessException, ex3?.ToString() ?? "no exception");
        }
        finally
        {
            security = dirInfo.GetAccessControl();
            security.RemoveAccessRule(deny);
            dirInfo.SetAccessControl(security);
        }

        Assert.Equal(new byte[] { 7, 7, 7 }, File.ReadAllBytes(target));
        Assert.Empty(TempFiles());
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void WindowsDaclCheck()
    {
        var target = Path.Combine(_dir, "v.klv");
        File.WriteAllBytes(target, new byte[] { 5, 5 });
        var extra = new SecurityIdentifier(WellKnownSidType.BuiltinGuestsSid, null);
        var info = new FileInfo(target);
        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(extra, FileSystemRights.ReadData, AccessControlType.Allow));
        info.SetAccessControl(security);
        var before = Describe(new FileInfo(target).GetAccessControl());

        AtomicFileWriter.Write(target, s => s.Write(new byte[] { 1, 2, 3 }));

        var after = Describe(new FileInfo(target).GetAccessControl());
        Assert.Equal(before, after);
        Assert.Contains(after, rule => rule.StartsWith(extra.Value, StringComparison.Ordinal));
    }
}
