using System.Buffers.Binary;
using System.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>Rules for the "Workbook" or "Book" stream of an .xls file, a sequence of records (MS-XLS).</summary>
internal static class LegacyExcelRules
{
    private const ushort Eof = 0x000A;
    private const ushort ExternSheet = 0x0017;
    private const ushort FilePass = 0x002F;
    private const ushort BoundSheet = 0x0085;
    private const ushort SupBook = 0x01AE;
    private const ushort Bof = 0x0809;

    private const ushort Biff5 = 0x0500;
    private const int MaxSheets = 10_000;

    private const string XlmMessage = "Excel 4.0 (XLM) macro sheet detected.";
    private const string VbaMessage = "VBA macros detected in an Excel workbook.";

    public static LegacyFinding Inspect(CompoundFileStream stream, CancellationToken token)
    {
        using var records = new BufferedStream(stream, 8192);
        var sheetOffsets = new List<uint>();
        ushort version = 0;

        // The first substream describes the whole workbook: its sheets, its links and whether it is encrypted.
        for (int count = 0; ; count++)
        {
            if ((count & 0xFFF) == 0)
                token.ThrowIfCancellationRequested();

            var (type, size) = ReadHeader(records);
            if (count == 0)
            {
                if (type != Bof || size < 4)
                    throw Damaged();
                version = BinaryPrimitives.ReadUInt16LittleEndian(ReadBody(records, size));
                continue;
            }

            switch (type)
            {
                case Eof:
                    return SheetFinding(records, sheetOffsets);

                case FilePass:
                    return LegacyFinding.Encrypted;

                case BoundSheet:
                case SupBook:
                case ExternSheet when version == Biff5: // the BIFF8 record of this number holds only indexes
                    var body = ReadBody(records, size);
                    if (type == BoundSheet)
                    {
                        if (size < 6 || sheetOffsets.Count == MaxSheets)
                            throw Damaged();
                        if (SheetTypeThreat(body[5]) is { } sheetThreat)
                            return LegacyFinding.Refused(sheetThreat);
                        sheetOffsets.Add(BinaryPrimitives.ReadUInt32LittleEndian(body));
                    }
                    else if (LinkThreat(LinkPath(type, body)) is { } linkThreat)
                    {
                        return LegacyFinding.Refused(linkThreat);
                    }
                    break;

                default:
                    records.Seek(size, SeekOrigin.Current);
                    break;
            }
        }
    }

    // BoundSheet8.dt: 0 worksheet, 1 macro sheet, 2 chart, 6 VBA module.
    private static string? SheetTypeThreat(byte sheetType) => sheetType switch
    {
        1 => XlmMessage,
        6 => VbaMessage,
        _ => null,
    };

    /// <summary>
    /// Each sheet states its type again in its own first record. The two can be made to disagree, so both are checked.
    /// </summary>
    private static LegacyFinding SheetFinding(BufferedStream records, List<uint> sheetOffsets)
    {
        Span<byte> body = stackalloc byte[4];
        foreach (uint offset in sheetOffsets)
        {
            records.Position = offset;
            var (type, size) = ReadHeader(records);
            if (type != Bof || size < body.Length)
                throw Damaged();
            records.ReadExactlyOrThrow(body);
            switch (BinaryPrimitives.ReadUInt16LittleEndian(body[2..]))
            {
                case 0x0040:
                    return LegacyFinding.Refused(XlmMessage);
                case 0x0006:
                    return LegacyFinding.Refused(VbaMessage);
            }
        }
        return LegacyFinding.None;
    }

    /// <summary>The path of an external reference, still encoded: SupBook.virtPath, or the BIFF5 ExternSheet string.</summary>
    private static string LinkPath(ushort type, ReadOnlySpan<byte> body)
    {
        if (type == ExternSheet)
            return body.Length < 2 ? string.Empty : Encoding.Latin1.GetString(body[1..]);
        if (body.Length < 6)
            return string.Empty; // a reference to this workbook or to add-in functions has no path

        int length = BinaryPrimitives.ReadUInt16LittleEndian(body[2..]);
        bool wide = (body[4] & 1) != 0;
        var characters = body[5..];
        characters = characters[..Math.Min(characters.Length, wide ? length * 2 : length)];
        return wide ? Encoding.Unicode.GetString(characters) : Encoding.Latin1.GetString(characters);
    }

    /// <summary>
    /// An encoded path starts with 0x01, and "0x01 0x01 @" stands for "\\". After "0x01 0x05" and a length comes a path
    /// that is not encoded any further. A path that is not encoded but contains the separator 0x03 is
    /// "program 0x03 topic": a DDE or OLE link (MS-XLS §2.5.277).
    /// </summary>
    private static string? LinkThreat(string path)
    {
        bool isPlain = path.Length > 3 && path.StartsWith("\u0001\u0005", StringComparison.Ordinal);
        if (path.StartsWith("\u0001\u0001@", StringComparison.Ordinal) || LinkRules.IsNetworkFile(isPlain ? path[3..] : path))
            return "Excel link to a network path (NTLM credential-leak risk) detected.";
        return path.Length > 0 && path[0] > '\u0003' && path.Contains('\u0003')
            ? "Excel DDE or OLE link detected."
            : null;
    }

    private static (ushort Type, ushort Size) ReadHeader(Stream records)
    {
        Span<byte> header = stackalloc byte[4];
        records.ReadExactlyOrThrow(header);
        return (BinaryPrimitives.ReadUInt16LittleEndian(header), BinaryPrimitives.ReadUInt16LittleEndian(header[2..]));
    }

    private static byte[] ReadBody(Stream records, ushort size)
    {
        var body = new byte[size];
        records.ReadExactlyOrThrow(body);
        return body;
    }

    private static void ReadExactlyOrThrow(this Stream stream, Span<byte> buffer)
    {
        if (stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false) < buffer.Length)
            throw Damaged();
    }

    private static InvalidDataException Damaged() => new("The Excel stream is damaged.");
}
