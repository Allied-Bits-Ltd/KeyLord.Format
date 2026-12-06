// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.IO;

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;

/// <summary>Replaces files atomically: the new content is written to a sibling temporary file and then swapped in.</summary>
public static class AtomicFileWriter
{
    /// <summary>The text between the target file name and the random suffix of a temporary file name.</summary>
    public const string TempInfix = ".tmp-";

    private const int WindowsNotSupported = 50;
    private const int WindowsAccessDenied = 5;
    private const int ErrnoPermission = 1;
    private const int ErrnoAccess = 13;
    private const int ErrnoCrossDevice = 18;
    private const int ErrnoNotSupportedLinux = 95;
    private const int ErrnoNotSupportedMac = 45;

    /// <summary>
    /// Writes <paramref name="targetPath"/> atomically. The content is produced by <paramref name="writeContent"/> into a temporary
    /// file next to the target; on success the temporary file replaces the target, and on any failure the target is left untouched
    /// and the temporary file is removed. A symbolic link is followed, so the real file is replaced and the link is kept.
    /// </summary>
    /// <param name="targetPath">The file to create or replace.</param>
    /// <param name="writeContent">Writes the new content. The stream is flushed to disk and closed afterwards.</param>
    /// <param name="options">Optional backup and fallback settings.</param>
    /// <exception cref="IOException">
    /// The file could not be replaced, including when the volume cannot replace files atomically and the fallback is not allowed.
    /// </exception>
    /// <exception cref="UnauthorizedAccessException">The file or the folder cannot be written.</exception>
    public static void Write(string targetPath, Action<Stream> writeContent, AtomicWriteOptions? options = null) =>
        Write(targetPath, writeContent, options, PlatformReplace);

    /// <summary>
    /// Deletes the temporary files that an interrupted <see cref="Write(string, Action{Stream}, AtomicWriteOptions?)"/> left next to
    /// <paramref name="targetPath"/>. Call it only when no write to that file is in progress.
    /// </summary>
    /// <param name="targetPath">The vault file whose leftovers are removed.</param>
    /// <returns>The number of files deleted.</returns>
    public static int DeleteLeftoverTempFiles(string targetPath)
    {
        var target = ResolveTarget(targetPath);
        var directory = Path.GetDirectoryName(target);
        if (directory is null || !Directory.Exists(directory))
        {
            return 0;
        }

        var prefix = Path.GetFileName(target) + TempInfix;
        var deleted = 0;
        foreach (var file in Directory.EnumerateFiles(directory, prefix + "*"))
        {
            if (!Path.GetFileName(file).StartsWith(prefix, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                File.Delete(file);
                deleted++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Still in use or protected: it stays and is retried at the next start.
            }
        }

        return deleted;
    }

    internal static void Write(string targetPath, Action<Stream> writeContent, AtomicWriteOptions? options, Action<string, string> replace)
    {
        ArgumentNullException.ThrowIfNull(targetPath);
        ArgumentNullException.ThrowIfNull(writeContent);
        ArgumentNullException.ThrowIfNull(replace);

        var target = ResolveTarget(targetPath);
        var directory = Path.GetDirectoryName(target) ?? throw new ArgumentException("The path has no directory.", nameof(targetPath));
        var temp = Path.Combine(directory, Path.GetFileName(target) + TempInfix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)));

        var replaced = false;
        try
        {
            var streamOptions = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows())
            {
                streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var stream = new FileStream(temp, streamOptions))
            {
                writeContent(stream);
                stream.Flush(flushToDisk: true);
            }

            if (OperatingSystem.IsWindows() && File.Exists(target))
            {
                CopyDacl(target, temp);
            }

            if (options?.BackupPath is { } backupPath && File.Exists(target))
            {
                if (Path.GetDirectoryName(Path.GetFullPath(backupPath)) is { Length: > 0 } backupDirectory)
                {
                    Directory.CreateDirectory(backupDirectory);
                }

                File.Copy(target, backupPath, overwrite: true);
            }

            try
            {
                replace(temp, target);
            }
            catch (ReplaceNotSupportedException ex)
            {
                if (options?.AllowNonAtomicFallback != true)
                {
                    throw new IOException(
                        "The volume cannot replace files atomically, so the file was not saved. Saving without atomic replacement must be allowed explicitly.",
                        ex);
                }

                CopyAndVerify(temp, target);
            }

            replaced = true;
        }
        finally
        {
            if (!replaced || File.Exists(temp))
            {
                TryDelete(temp);
            }
        }
    }

    internal static IOException ReplaceNotSupported() => new ReplaceNotSupportedException();

    private static string ResolveTarget(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var full = Path.GetFullPath(path);
        if (new FileInfo(full).LinkTarget is null)
        {
            return full;
        }

        return File.ResolveLinkTarget(full, returnFinalTarget: true)?.FullName ?? full;
    }

    [SupportedOSPlatform("windows")]
    private static void CopyDacl(string source, string destination)
    {
        var original = new FileInfo(source).GetAccessControl(AccessControlSections.Access);

        // A security object returned by GetAccessControl only persists the sections it has modified, so the descriptor is
        // loaded into a fresh object, which marks the access section as modified.
        var copy = new FileSecurity();
        copy.SetSecurityDescriptorBinaryForm(original.GetSecurityDescriptorBinaryForm(), AccessControlSections.Access);
        new FileInfo(destination).SetAccessControl(copy);
    }

    private static void CopyAndVerify(string temp, string target)
    {
        File.Copy(temp, target, overwrite: true);
        if (!SHA256.HashData(File.ReadAllBytes(temp)).AsSpan().SequenceEqual(SHA256.HashData(File.ReadAllBytes(target))))
        {
            throw new IOException("The saved file did not match what was written; it was not verified.");
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort; DeleteLeftoverTempFiles removes it at the next start.
        }
    }

    private static void PlatformReplace(string temp, string target)
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsReplace(temp, target);
        }
        else
        {
            PosixReplace(temp, target);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void WindowsReplace(string temp, string target)
    {
        if (NativeMethods.MoveFileEx(temp, target, NativeMethods.MoveFileReplaceExisting | NativeMethods.MoveFileWriteThrough))
        {
            return;
        }

        var error = Marshal.GetLastPInvokeError();
        throw error switch
        {
            WindowsNotSupported => ReplaceNotSupported(),
            WindowsAccessDenied => new UnauthorizedAccessException(new Win32Exception(error).Message),
            _ => new IOException(new Win32Exception(error).Message, unchecked((int)(0x80070000u | (uint)error))),
        };
    }

    private static void PosixReplace(string temp, string target)
    {
        if (NativeMethods.Rename(temp, target) != 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            throw errno switch
            {
                ErrnoCrossDevice or ErrnoNotSupportedLinux or ErrnoNotSupportedMac => ReplaceNotSupported(),
                ErrnoPermission or ErrnoAccess => new UnauthorizedAccessException("The file cannot be replaced (errno " + errno + ")."),
                _ => new IOException("The file cannot be replaced (errno " + errno + ")."),
            };
        }

        FsyncDirectory(Path.GetDirectoryName(target)!);
    }

    private static void FsyncDirectory(string directory)
    {
        // The rename has already happened, so a failure here must not report the save as failed.
        var fd = NativeMethods.Open(directory, 0);
        if (fd < 0)
        {
            return;
        }

        try
        {
            _ = NativeMethods.Fsync(fd);
        }
        finally
        {
            _ = NativeMethods.Close(fd);
        }
    }

#pragma warning disable RCS1194 // Private marker type; only the parameterless constructor is used.
    private sealed class ReplaceNotSupportedException : IOException
    {
        public ReplaceNotSupportedException()
            : base("The volume does not support atomic replacement.")
        {
        }
    }
#pragma warning restore RCS1194
}
