// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.IO;

/// <summary>Options for <see cref="AtomicFileWriter.Write(string, Action{Stream}, AtomicWriteOptions?)"/>.</summary>
/// <param name="BackupPath">
/// When set and the target exists, a copy of the previous target content is placed here before the target is replaced.
/// </param>
/// <param name="AllowNonAtomicFallback">
/// When <see langword="true"/> and the volume cannot replace files atomically, the new content is copied over the target and
/// verified by re-reading it. When <see langword="false"/>, such a volume makes the save fail.
/// </param>
public sealed record AtomicWriteOptions(string? BackupPath = null, bool AllowNonAtomicFallback = false);
