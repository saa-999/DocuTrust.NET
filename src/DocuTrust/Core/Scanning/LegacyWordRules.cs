using System.Buffers;
using System.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>Rules for the "WordDocument" stream of a .doc file (MS-DOC).</summary>
internal static class LegacyWordRules
{
    /// <summary>Enough for the field name and the beginning of its target, which decide the verdict.</summary>
    private const int MaxInstructionChars = 300;

    // Word stores fields inline in the text: 0x13 instruction 0x14 result 0x15.
    private const char FieldBegin = '\u0013';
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
            if (ReadInstruction(wide ? window[1..] : window, wide ? 2 : 1) is { } instruction
                && FieldInstruction.FindThreat(instruction) is { } threat)
                return threat;
        }
    }

    private static string? ReadInstruction(ReadOnlySpan<byte> text, int charSize)
    {
        StringBuilder? instruction = null;
        for (int i = 0; i + charSize <= text.Length && (i / charSize) < MaxInstructionChars; i += charSize)
        {
            char c = charSize == 1 ? (char)text[i] : (char)(text[i] | text[i + 1] << 8);
            if (instruction == null)
            {
                // The byte 0x13 is common in the binary parts of the stream; a field name follows only a real field.
                if (c is ' ' or '"')
                    continue;
                if (!char.IsAsciiLetter(c))
                    return null;
                instruction = new StringBuilder();
            }
            if (c == FieldBegin)
            {
                instruction.Append(FieldInstruction.NestedFieldMarker);
                break;
            }
            if (c is > FieldBegin and <= FieldEnd or '\0')
                break;
            instruction.Append(c);
        }
        return instruction?.ToString();
    }
}
