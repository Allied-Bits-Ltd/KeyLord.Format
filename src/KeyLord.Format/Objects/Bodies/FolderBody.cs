// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Objects.Bodies;

using KeyLord.Format.Tlv;

/// <summary>The body of a folder.</summary>
/// <param name="Title">The title.</param>
/// <param name="Created">When the folder was created.</param>
/// <param name="Modified">When the folder was last modified.</param>
/// <param name="Label">The optional label.</param>
public sealed record FolderBody(string Title, VaultTimestamp Created, VaultTimestamp Modified, string? Label) : IObjectBody
{
    /// <summary>Prints the members that are not vault content; text and bytes never appear, only lengths and counts.</summary>
    /// <param name="builder">The builder to print to.</param>
    /// <returns>True when members were printed.</returns>
    #pragma warning disable IDE0051, CA1822 // Called by the synthesized ToString.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("TitleLength = ").Append(Title?.Length ?? 0);
        return true;
    }
    #pragma warning restore IDE0051, CA1822

    /// <summary>Gets the kind of the object, which is always <see cref="ObjectKind.Folder"/>.</summary>
    public ObjectKind Kind => ObjectKind.Folder;

    /// <summary>Gets the body elements that this reader does not know, kept so that they are written back unchanged.</summary>
    public IReadOnlyList<TlvElement> UnknownElements { get; init; } = [];
}
