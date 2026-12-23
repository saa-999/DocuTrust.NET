using System.Buffers;
using System.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>Rules for the "WordDocument" stream of a .doc file (MS-DOC).</summary>
internal static class LegacyWordRules
{
    /// <summary>
    /// Enough for the field name and the beginning of its target, which decide the verdict. A field that pushes them
    /// further away is refused.
    /// </summary>
    private const int MaxInstructionChars = 2000;

    // Word stores fields inline in the text: 0x13 instruction 0x14 result 0x15.
    private const char FieldBegin = '\u0013';
    private const char FieldSeparator = '\u0014';
    private const char FieldEnd = '\u0015';

    public static async Task<LegacyFinding> InspectAsync(CompoundFileStream stream, ArrayPool<byte> pool, CancellationToken token)
    {
        // FibBase: a 16-bit field at offset 10 whose bit 8 is fEncrypted (MS-DOC §2.5.2).
        var fib = new byte[12];
        if (stream.ReadAtLeast(fib, fib.Length, throwOnEndOfStream: false) < fib.Length)
            throw new InvalidDataException("The Word stream is too short.");
        if ((fib[11] & 1) != 0)
            return LegacyFinding.Encrypted;

        stream.Position = 0;
        string? threat = null;
        await PooledChunkReader.ReadAsync(stream, pool, overlap: MaxInstructionChars * 2 + 2, long.MaxValue,
            (window, _) => (threat = FieldThreat(window)) != null, token).ConfigureAwait(false);
        return threat == null ? LegacyFinding.None : LegacyFinding.Refused(threat);
    }

    private static string? FieldThreat(ReadOnlySpan<byte> window)
    {
        while (true)
        {
            int begin = window.IndexOf((byte)FieldBegin);
            if (begin < 0)
                return null;
            window = window[(begin + 1)..];

            // Text is stored in one byte or two bytes per character.
            bool wide = window.Length > 0 && window[0] == 0;
            var text = new FieldText(wide ? window[1..] : window, wide ? 2 : 1);
            if (InstructionThreat(text) is { } threat)
                return threat;
        }
    }

    private static string? InstructionThreat(FieldText text)
    {
        int start = SkipPadding(text);
        if (start == MaxInstructionChars)
            return FieldInstruction.FindThreat(string.Empty, isCutOff: true);
        if (start == text.Length)
            return null;

        // The byte 0x13 is common in the binary parts of the stream; a field name follows only a real field.
        if (text[start] == FieldBegin && IsField(text.From(start + 1)))
            return FieldInstruction.FindThreat(FieldInstruction.NestedFieldMarker.ToString());
        if (!char.IsAsciiLetter(text[start]))
            return null;

        var instruction = new StringBuilder();
        int nesting = 0;
        int i = start;
        for (; i < text.Length && i < MaxInstructionChars; i++)
        {
            char c = text[i];
            if (c == '\0' || (nesting == 0 && c is FieldSeparator or FieldEnd))
                break;
            if (c == FieldBegin && nesting++ == 0)
                instruction.Append(FieldInstruction.NestedFieldMarker);
            else if (c == FieldEnd)
                nesting--;
            else if (nesting == 0)
                instruction.Append(c);
        }

        // Text never contains zeros, so a field that seems to end at one has not been read to its end. A text that
        // ends with the window is not cut off: the next window starts early enough to hold all of it.
        bool isCutOff = i == MaxInstructionChars || (i < text.Length && text[i] == '\0');
        return FieldInstruction.FindThreat(instruction.ToString(), isCutOff);
    }

    /// <summary>The number of characters that Word skips in front of the field name.</summary>
    private static int SkipPadding(FieldText text)
    {
        int i = 0;
        while (i < text.Length && i < MaxInstructionChars
               && text[i] is not ('\0' or FieldBegin or FieldSeparator or FieldEnd) && FieldInstruction.IsPadding(text[i]))
            i++;
        return i;
    }

    /// <summary>
    /// True when the text after a 0x13 reads like a field up to its end: a name of two letters or more, no control
    /// characters, and one of the two marks that close a field code. Random data does not look like that.
    /// </summary>
    private static bool IsField(FieldText text)
    {
        int i = SkipPadding(text);
        int name = i;
        while (i < text.Length && char.IsAsciiLetter(text[i]))
            i++;
        if (i - name < 2)
            return false;
        for (; i < text.Length && i < MaxInstructionChars; i++)
        {
            if (text[i] is FieldBegin or FieldSeparator or FieldEnd)
                return true;
            if (char.IsControl(text[i]) && text[i] is not ('\t' or '\r' or '\v'))
                return false;
        }
        return i == MaxInstructionChars;
    }

    /// <summary>The bytes after a field mark, seen as characters.</summary>
    private readonly ref struct FieldText(ReadOnlySpan<byte> bytes, int charSize)
    {
        private readonly ReadOnlySpan<byte> _bytes = bytes;
        private readonly int _charSize = charSize;

        public int Length => _bytes.Length / _charSize;

        public char this[int index]
        {
            get
            {
                if (_charSize == 2)
                    return (char)(_bytes[index * 2] | _bytes[index * 2 + 1] << 8);
                byte value = _bytes[index];
                return value is 0x93 or 0x94 ? '"' : (char)value; // the typographic quotes of Windows-1252
            }
        }

        public FieldText From(int index) => new(_bytes[(index * _charSize)..], _charSize);
    }
}
