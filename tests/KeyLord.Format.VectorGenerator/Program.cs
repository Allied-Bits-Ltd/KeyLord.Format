// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.VectorGenerator;

/// <summary>
/// Writes or checks the published test vectors. <c>write &lt;dir&gt;</c> writes every file; <c>check &lt;dir&gt;</c> exits with 1
/// and lists the files that differ, are missing or are not generated, and exits with 0 when the folder is byte-identical.
/// The <c>README.md</c> of the folder is written by hand and is not part of the comparison.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length != 2 || (args[0] != "write" && args[0] != "check"))
        {
            Console.Error.WriteLine("Usage: KeyLord.Format.VectorGenerator write|check <directory>");
            return 2;
        }

        var directory = Path.GetFullPath(args[1]);
        var generated = VectorGenerator.Generate();
        if (args[0] == "write")
        {
            foreach (var (relative, content) in generated)
            {
                var path = Path.Combine(directory, relative.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllBytes(path, content);
            }

            Console.WriteLine($"Wrote {generated.Count} files to {directory}.");
            return 0;
        }

        var problems = new List<string>();
        foreach (var (relative, content) in generated)
        {
            var path = Path.Combine(directory, relative.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(path))
            {
                problems.Add($"missing: {relative}");
            }
            else if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(content))
            {
                problems.Add($"differs: {relative}");
            }
        }

        if (Directory.Exists(directory))
        {
            foreach (var path in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(directory, path).Replace('\\', '/');
                if (relative != "README.md" && !generated.ContainsKey(relative))
                {
                    problems.Add($"extra: {relative}");
                }
            }
        }

        foreach (var problem in problems.Order(StringComparer.Ordinal))
        {
            Console.WriteLine(problem);
        }

        Console.WriteLine(problems.Count == 0 ? $"All {generated.Count} files are identical." : $"{problems.Count} problem(s).");
        return problems.Count == 0 ? 0 : 1;
    }
}
