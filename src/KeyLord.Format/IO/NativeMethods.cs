// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.IO;

using System.Reflection;
using System.Runtime.InteropServices;

/// <summary>Operating system calls used for atomic file replacement.</summary>
internal static partial class NativeMethods
{
    internal const uint MoveFileReplaceExisting = 0x1;
    internal const uint MoveFileWriteThrough = 0x8;

    private const string Libc = "libc";

    static NativeMethods()
    {
        if (OperatingSystem.IsLinux())
        {
            // The bare name "libc" does not resolve everywhere on Linux; the versioned file name does.
            NativeLibrary.SetDllImportResolver(typeof(NativeMethods).Assembly, ResolveLibc);
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "MoveFileExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool MoveFileEx(string existingFileName, string newFileName, uint flags);

    [LibraryImport(Libc, EntryPoint = "rename", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial int Rename(string oldPath, string newPath);

    [LibraryImport(Libc, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial int Open(string path, int flags);

    [LibraryImport(Libc, EntryPoint = "fsync", SetLastError = true)]
    internal static partial int Fsync(int fd);

    [LibraryImport(Libc, EntryPoint = "close", SetLastError = true)]
    internal static partial int Close(int fd);

    private static nint ResolveLibc(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName == Libc && NativeLibrary.TryLoad("libc.so.6", assembly, searchPath, out var handle))
        {
            return handle;
        }

        return 0;
    }
}
