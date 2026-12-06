// Copyright (c) Allied Bits Ltd.. Licensed under the Apache License, Version 2.0.

namespace KeyLord.Format.Tlv;

using System.Buffers.Binary;
using System.Text;

/// <summary>A decoded or built TLV element.</summary>
public sealed class TlvElement
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);
    private static readonly IReadOnlyList<TlvElement> NoChildren = Array.Empty<TlvElement>();

    private readonly int _valueLength;

    private TlvElement(
        ushort tag,
        TlvType type,
        ReadOnlyMemory<byte> value,
        IReadOnlyList<TlvElement> children,
        bool isKnown,
        ReadOnlyMemory<byte>? raw)
    {
        Tag = tag;
        Type = type;
        Value = value;
        Children = children;
        IsKnown = isKnown;
        Raw = raw;
        if (type == TlvType.Container && raw is null)
        {
            var total = 0;
            foreach (var child in children)
            {
                total = checked(total + child.EncodedLength);
            }

            _valueLength = total;
        }
        else
        {
            _valueLength = value.Length;
        }
    }

    /// <summary>Gets the element tag.</summary>
    public ushort Tag { get; }

    /// <summary>Gets the value type.</summary>
    public TlvType Type { get; }

    /// <summary>Gets the encoded value. For a container built in memory it is empty: the content is in <see cref="Children"/>.</summary>
    public ReadOnlyMemory<byte> Value { get; }

    /// <summary>Gets the child elements of a container; empty for any other type.</summary>
    public IReadOnlyList<TlvElement> Children { get; }

    /// <summary>Gets a value indicating whether a schema rule matched this element.</summary>
    public bool IsKnown { get; }

    /// <summary>Gets a value indicating whether the tag is ignorable (bit 15 set).</summary>
    public bool IsIgnorable => (Tag & 0x8000) != 0;

    /// <summary>Gets the encoded length: the seven-byte header plus the value length.</summary>
    public int EncodedLength => TlvHeader.Size + _valueLength;

    /// <summary>Gets the exact bytes of the element as decoded; null for an element that was built in memory.</summary>
    public ReadOnlyMemory<byte>? Raw { get; }

    /// <summary>Gets the child elements that no schema rule matched.</summary>
    public IEnumerable<TlvElement> Unknown => Children.Where(static c => !c.IsKnown);

    /// <summary>Creates an integer element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfInt64(ushort tag, long value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return Leaf(tag, TlvType.Int64, bytes);
    }

    /// <summary>Creates a boolean element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfBool(ushort tag, bool value) => Leaf(tag, TlvType.Bool, new[] { value ? (byte)1 : (byte)0 });

    /// <summary>Creates a bytes element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The value.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfBytes(ushort tag, ReadOnlyMemory<byte> value) => Leaf(tag, TlvType.Bytes, value);

    /// <summary>Creates a string element holding strict UTF-8.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The text.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfString(ushort tag, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.StartsWith('\uFEFF'))
        {
            throw new ArgumentException("A string must not start with a byte order mark.", nameof(value));
        }

        return Leaf(tag, TlvType.String, StrictUtf8.GetBytes(value));
    }

    /// <summary>Creates an identifier element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="idType">One of <see cref="TlvType.Uuid"/>, <see cref="TlvType.ObjectRef"/> or <see cref="TlvType.ChangeRef"/>.</param>
    /// <param name="value">The identifier.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfId(ushort tag, TlvType idType, Id16 value)
    {
        if (idType is not (TlvType.Uuid or TlvType.ObjectRef or TlvType.ChangeRef))
        {
            throw new ArgumentOutOfRangeException(nameof(idType), "Not an identifier type.");
        }

        return Leaf(tag, idType, value.ToArray());
    }

    /// <summary>Creates a timestamp element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="value">The timestamp.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfTimestamp(ushort tag, VaultTimestamp value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value.UnixMilliseconds);
        return Leaf(tag, TlvType.Timestamp, bytes);
    }

    /// <summary>Creates a container element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="children">The child elements.</param>
    /// <returns>The element.</returns>
    public static TlvElement OfContainer(ushort tag, IEnumerable<TlvElement> children)
    {
        ArgumentNullException.ThrowIfNull(children);
        try
        {
            return new TlvElement(tag, TlvType.Container, ReadOnlyMemory<byte>.Empty, children.ToArray(), true, null);
        }
        catch (OverflowException)
        {
            throw new ArgumentException("The container is too large.", nameof(children));
        }
    }

    /// <summary>Reads the value of an integer element.</summary>
    /// <returns>The integer.</returns>
    public long AsInt64() => TlvValues.ReadInt64(Require(TlvType.Int64));

    /// <summary>Reads the value of a boolean element.</summary>
    /// <returns>The boolean.</returns>
    public bool AsBool() => TlvValues.ReadBool(Require(TlvType.Bool));

    /// <summary>Reads the value of a string element.</summary>
    /// <returns>The text.</returns>
    public string AsString() => TlvValues.ReadString(Require(TlvType.String));

    /// <summary>Reads the value of an identifier element.</summary>
    /// <returns>The identifier.</returns>
    public Id16 AsId()
    {
        if (Type is not (TlvType.Uuid or TlvType.ObjectRef or TlvType.ChangeRef))
        {
            throw new InvalidOperationException("The element is not an identifier.");
        }

        return TlvValues.ReadId(Value.Span);
    }

    /// <summary>Reads the value of a timestamp element.</summary>
    /// <returns>The timestamp.</returns>
    public VaultTimestamp AsTimestamp() => TlvValues.ReadTimestamp(Require(TlvType.Timestamp));

    /// <summary>Returns the value of a bytes element.</summary>
    /// <returns>The bytes.</returns>
    public ReadOnlyMemory<byte> AsBytes()
    {
        Require(TlvType.Bytes);
        return Value;
    }

    /// <summary>Returns the first child with the given tag, or null.</summary>
    /// <param name="tag">The tag.</param>
    /// <returns>The child or null.</returns>
    public TlvElement? Single(ushort tag)
    {
        foreach (var child in Children)
        {
            if (child.Tag == tag)
            {
                return child;
            }
        }

        return null;
    }

    /// <summary>Returns every child with the given tag, in order.</summary>
    /// <param name="tag">The tag.</param>
    /// <returns>The children.</returns>
    public IEnumerable<TlvElement> All(ushort tag) => Children.Where(c => c.Tag == tag);

    /// <summary>Creates a decoded element.</summary>
    /// <param name="tag">The tag.</param>
    /// <param name="type">The type.</param>
    /// <param name="value">The value bytes.</param>
    /// <param name="children">The children of a container.</param>
    /// <param name="raw">The element's exact bytes.</param>
    /// <returns>The element.</returns>
    internal static TlvElement Decoded(ushort tag, TlvType type, ReadOnlyMemory<byte> value, IReadOnlyList<TlvElement> children, ReadOnlyMemory<byte> raw)
        => new(tag, type, value, children, false, raw);

    /// <summary>
    /// Returns a deep copy that shares no memory with this element: the value, the exact bytes and every child are copied.
    /// Use it to keep an element after the buffer it was decoded from is wiped or reused.
    /// </summary>
    /// <returns>The copy, with the same tag, type, raw bytes and known flag.</returns>
    public TlvElement Detach()
    {
        ReadOnlyMemory<byte> value;
        ReadOnlyMemory<byte>? raw = null;
        if (Raw is { } original)
        {
            var copy = original.ToArray();
            raw = copy;
            value = copy.AsMemory(TlvHeader.Size);
        }
        else
        {
            value = Value.IsEmpty ? Value : Value.ToArray();
        }

        var children = Children.Count == 0 ? Children : Children.Select(static c => c.Detach()).ToArray();
        return new TlvElement(Tag, Type, value, children, IsKnown, raw);
    }

    /// <summary>Returns a built copy without raw bytes; children are stripped recursively.</summary>
    /// <returns>The copy.</returns>
    internal TlvElement StripRaw()
    {
        if (Type != TlvType.Container)
        {
            return new TlvElement(Tag, Type, Value, NoChildren, IsKnown, null);
        }

        return new TlvElement(Tag, Type, ReadOnlyMemory<byte>.Empty, Children.Select(static c => c.StripRaw()).ToArray(), IsKnown, null);
    }

    /// <summary>Returns a copy marked as known, with the given children.</summary>
    /// <param name="children">The children of the copy.</param>
    /// <returns>The copy.</returns>
    internal TlvElement AsKnown(IReadOnlyList<TlvElement> children)
        => new(Tag, Type, Value, children, true, Raw);

    private static TlvElement Leaf(ushort tag, TlvType type, ReadOnlyMemory<byte> value)
        => new(tag, type, value, NoChildren, true, null);

    private ReadOnlySpan<byte> Require(TlvType expected)
    {
        if (Type != expected)
        {
            throw new InvalidOperationException("The element has a different type.");
        }

        return Value.Span;
    }
}
