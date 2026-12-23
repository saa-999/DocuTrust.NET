using System.Buffers.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>What a stream dictionary says about filters.</summary>
internal enum PdfFilterEntry : byte
{
    None,
    Named,

    /// <summary>Several entries, an empty one, or one that is stored somewhere else.</summary>
    Unclear,
}

/// <summary>Reads small pieces of PDF syntax from bytes, without a parser and without allocating.</summary>
internal static class PdfSyntax
{
    // ISO 32000-1 §7.2.2
    public static bool IsWhiteSpace(byte b) => b is 0x00 or 0x09 or 0x0A or 0x0C or 0x0D or 0x20;

    public static bool IsDelimiter(byte b) => b is
        (byte)'(' or (byte)')' or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']' or (byte)'{' or (byte)'}' or (byte)'/' or (byte)'%';

    public static ReadOnlySpan<byte> SkipWhiteSpace(ReadOnlySpan<byte> value)
    {
        int i = 0;
        while (i < value.Length && IsWhiteSpace(value[i]))
            i++;
        return value[i..];
    }

    public static int CountDigits(ReadOnlySpan<byte> value)
    {
        int count = value.IndexOfAnyExceptInRange((byte)'0', (byte)'9');
        return count < 0 ? value.Length : count;
    }

    /// <summary>
    /// Reads "number generation R" at the start of <paramref name="value"/>. False when it is something else, or when
    /// the text ends too early to tell.
    /// </summary>
    public static bool TryReadReference(ReadOnlySpan<byte> value, out int numberLength, out int generationStart, out int length)
    {
        generationStart = length = 0;
        numberLength = CountDigits(value);
        if (numberLength == 0)
            return false;

        var rest = SkipWhiteSpace(value[numberLength..]);
        generationStart = value.Length - rest.Length;
        int generationLength = CountDigits(rest);
        if (generationStart == numberLength || generationLength == 0)
            return false;

        rest = SkipWhiteSpace(rest[generationLength..]);
        if (rest.Length < 2 || rest[0] != 'R' || !(IsWhiteSpace(rest[1]) || IsDelimiter(rest[1])))
            return false;
        length = value.Length - rest.Length + 1;
        return true;
    }

    /// <summary>
    /// Reads a dictionary made only of names, numbers, references, arrays and dictionaries: a form that every reader
    /// understands in the same way.
    /// </summary>
    /// <param name="text">The dictionary, with at most white space before it.</param>
    /// <param name="mustContain">Index in <paramref name="text"/> that has to lie inside the dictionary.</param>
    /// <param name="length">Index of the first byte after the dictionary.</param>
    /// <param name="filter">What the dictionary says about filters.</param>
    /// <param name="count">The number in <c>/N</c>, the largest one if there are several, or 0.</param>
    /// <returns>False when the text is anything else.</returns>
    public static bool TryReadPlainDictionary(ReadOnlySpan<byte> text, int mustContain, out int length, out PdfFilterEntry filter, out long count)
    {
        length = 0;
        filter = PdfFilterEntry.None;
        count = 0;
        var rest = SkipWhiteSpace(text);
        if (!rest.StartsWith("<<"u8))
            return false;
        rest = SkipWhiteSpace(rest[2..]);

        while (!rest.StartsWith(">>"u8))
        {
            if (!TryReadName(ref rest, out var key))
                return false;
            if (key.SequenceEqual("N"u8))
                count = Math.Max(count, ReadCount(rest));
            if (!TryReadValue(ref rest, out bool startsWithName))
                return false;
            // /F is the short form in inline images, and PdfPig accepts it everywhere.
            if (key.SequenceEqual("Filter"u8) || key.SequenceEqual("F"u8))
                filter = startsWithName && filter == PdfFilterEntry.None && key.Length > 1 ? PdfFilterEntry.Named : PdfFilterEntry.Unclear;
        }

        length = text.Length - rest.Length + 2;
        return length > mustContain;
    }

    /// <summary>Skips one value. <paramref name="startsWithName"/>: it is a name, or an array whose first item is one.</summary>
    private static bool TryReadValue(ref ReadOnlySpan<byte> rest, out bool startsWithName)
    {
        startsWithName = rest.StartsWith("/"u8) || (rest.StartsWith("["u8) && SkipWhiteSpace(rest[1..]).StartsWith("/"u8));

        int open = 0; // arrays and dictionaries; which of the two closes where is not checked, only the count
        do
        {
            if (rest.IsEmpty)
                return false;
            if (rest.StartsWith("<<"u8) || rest[0] == '[')
            {
                open++;
                rest = rest[(rest[0] == '[' ? 1 : 2)..];
            }
            else if (open > 0 && (rest.StartsWith(">>"u8) || rest[0] == ']'))
            {
                open--;
                rest = rest[(rest[0] == ']' ? 1 : 2)..];
            }
            else if (rest[0] == '/')
            {
                if (!TryReadName(ref rest, out _))
                    return false;
                continue;
            }
            else if (TryReadReference(rest, out _, out _, out int length))
            {
                rest = rest[length..];
            }
            else if (!TryReadPlainWord(ref rest))
            {
                return false;
            }
            rest = SkipWhiteSpace(rest);
        }
        while (open > 0);
        return true;
    }

    private static bool TryReadName(ref ReadOnlySpan<byte> rest, out ReadOnlySpan<byte> name)
    {
        name = default;
        if (rest.IsEmpty || rest[0] != '/')
            return false;
        name = rest[1..][..WordLength(rest[1..])];
        rest = SkipWhiteSpace(rest[(1 + name.Length)..]);
        return !name.IsEmpty && !name.Contains((byte)'#');
    }

    private static bool TryReadPlainWord(ref ReadOnlySpan<byte> rest)
    {
        var word = rest[..WordLength(rest)];
        rest = rest[word.Length..];
        return IsPlainNumber(word) || word.SequenceEqual("true"u8) || word.SequenceEqual("false"u8) || word.SequenceEqual("null"u8);
    }

    // PdfPig drops what it cannot read as a number ("1.2.3"), and then takes the next key for the value.
    private static bool IsPlainNumber(ReadOnlySpan<byte> word)
    {
        if (!word.IsEmpty && word[0] is (byte)'+' or (byte)'-')
            word = word[1..];
        int whole = CountDigits(word);
        if (whole == word.Length)
            return whole > 0;
        int fraction = word.Length - whole - 1;
        return word[whole] == '.' && whole + fraction > 0 && CountDigits(word[(whole + 1)..]) == fraction;
    }

    private static long ReadCount(ReadOnlySpan<byte> number)
    {
        if (number.StartsWith("+"u8))
            number = number[1..];
        var digits = number[..CountDigits(number)];
        return digits.IsEmpty ? 0
            : Utf8Parser.TryParse(digits, out long value, out _) ? value
            : long.MaxValue;
    }

    private static int WordLength(ReadOnlySpan<byte> text)
    {
        int length = 0;
        while (length < text.Length && !IsWhiteSpace(text[length]) && !IsDelimiter(text[length]))
            length++;
        return length;
    }
}
