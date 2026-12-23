using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Rules for the streams of a .ppt file (MS-PPT). Its records nest, and PowerPoint jumps to some of them by offset, so
/// following the nesting could miss one that is reached another way. These rules look for the headers of the records
/// that matter wherever they are.
/// </summary>
internal static class LegacyPowerPointRules
{
    // A record header: version and instance (2 bytes), type (2), length (4).
    private const int HeaderSize = 8;

    /// <summary>The longest header plus content that a rule below reads.</summary>
    private const int MaxRecordRead = HeaderSize + 16;

    // 0xE391C05F marks a file that is not encrypted.
    private const uint EncryptedToken = 0xF3D1C4DF;

    /// <summary>High byte of the type of every record that the rules below look for.</summary>
    private static readonly SearchValues<byte> TypeHighBytes = SearchValues.Create([0x03, 0x0F, 0x10, 0x2F]);

    public static LegacyFinding InspectCurrentUser(CompoundFileStream stream)
    {
        // CurrentUserAtom: record header, size (4 bytes), headerToken (MS-PPT §2.3.2).
        Span<byte> atom = stackalloc byte[16];
        return stream.ReadAtLeast(atom, atom.Length, throwOnEndOfStream: false) == atom.Length
            && BinaryPrimitives.ReadUInt32LittleEndian(atom[12..]) == EncryptedToken
                ? LegacyFinding.Encrypted
                : LegacyFinding.None;
    }

    /// <summary>Embedded OLE objects, which PowerPoint compresses, are added to <paramref name="embedded"/>.</summary>
    public static async Task<LegacyFinding> InspectAsync(
        CompoundFileStream stream, List<EmbeddedObject> embedded, int maxEmbedded, ArrayPool<byte> pool, CancellationToken token)
    {
        var finding = LegacyFinding.None;
        long next = 0; // windows overlap; records before this offset were seen in the previous one
        await PooledChunkReader.ReadAsync(stream, pool, overlap: MaxRecordRead, long.MaxValue, (window, windowOffset) =>
        {
            for (int i = (int)Math.Max(0, next - windowOffset); i + HeaderSize <= window.Length; i++)
            {
                // Bytes 2 and 3 are the record type, low byte first.
                int step = window[(i + 3)..].IndexOfAny(TypeHighBytes);
                if (step < 0 || (i += step) + HeaderSize > window.Length)
                    break;
                // Leave a record cut off by the end of this window to the next one.
                if (i + MaxRecordRead > window.Length && windowOffset + window.Length < stream.Length)
                {
                    next = windowOffset + i;
                    return false;
                }

                finding = InspectRecord(window[i..], stream.Length - (windowOffset + i));
                if (finding != LegacyFinding.None)
                    return true;
                if (OleObjectAt(window[i..], stream, windowOffset + i) is { } found)
                {
                    embedded.Add(found);
                    if (embedded.Count > maxEmbedded)
                        return true;
                }
            }
            next = windowOffset + Math.Max(0, window.Length - HeaderSize + 1);
            return false;
        }, token).ConfigureAwait(false);
        return finding;
    }

    /// <param name="record">The record header and what follows it in the window.</param>
    /// <param name="available">Bytes from here to the end of the stream; a real record fits in them.</param>
    private static LegacyFinding InspectRecord(ReadOnlySpan<byte> record, long available)
    {
        uint versionAndType = BinaryPrimitives.ReadUInt32LittleEndian(record);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(record[4..]);
        if (HeaderSize + (long)length > available)
            return LegacyFinding.None;
        return versionAndType switch
        {
            // VbaInfoContainer holds one VbaInfoAtom; it is written only when there is a VBA project.
            0x03FF_001F when length == 0x14 => LegacyFinding.Refused("VBA macros detected in a PowerPoint file."),
            0x0FEE_000F => LegacyFinding.Refused("ActiveX control detected in a PowerPoint file."), // ExControlContainer
            0x2F14_000F => LegacyFinding.Encrypted,                                                  // CryptSession10Container
            // InteractiveInfoAtom: byte 8 of the content is the action of a click, 1 for a macro and 2 for a program.
            0x0FF3_0000 when length == 0x10 && record.Length >= MaxRecordRead && record[HeaderSize + 8] is 1 or 2
                => LegacyFinding.Refused("PowerPoint run-program/macro action detected."),
            _ => LegacyFinding.None,
        };
    }

    /// <summary>ExOleObjStg: a compound file, stored as it is or as its decompressed size followed by zlib data.</summary>
    private static EmbeddedObject? OleObjectAt(ReadOnlySpan<byte> record, CompoundFileStream stream, long offset)
    {
        uint versionAndType = BinaryPrimitives.ReadUInt32LittleEndian(record);
        if (versionAndType is not (0x1011_0000 or 0x1011_0010))
            return null;

        long length = BinaryPrimitives.ReadUInt32LittleEndian(record[4..]);
        bool compressed = versionAndType == 0x1011_0010;
        var content = compressed
            ? stream.Slice(offset + HeaderSize + 4, length - 4)
            : stream.Slice(offset + HeaderSize, length);
        return new EmbeddedObject(
            () => compressed ? new ZLibStream(content, CompressionMode.Decompress) : content,
            content.Length,
            IsGuess: true);
    }
}
