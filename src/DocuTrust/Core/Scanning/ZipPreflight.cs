using System.Buffers;
using System.Buffers.Binary;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Counts central-directory records before <see cref="System.IO.Compression.ZipArchive"/> materialises them.
/// ZipArchive reads every record until the signature stops matching and only then compares with the declared
/// count, so a small file with millions of records would allocate millions of entry objects first.
/// </summary>
internal static class ZipPreflight
{
    private const uint EndOfCentralDirectorySignature = 0x06054b50;
    private const uint Zip64LocatorSignature = 0x07064b50;
    private const uint Zip64EndOfCentralDirectorySignature = 0x06064b50;
    private const uint CentralHeaderSignature = 0x02014b50;
    private const int EndOfCentralDirectorySize = 22;
    private const int Zip64LocatorSize = 20;
    private const int Zip64EndOfCentralDirectorySize = 56;
    private const int CentralHeaderSize = 46;

    /// <summary>Returns a safe threat message when the archive is malformed or has too many entries; otherwise null.</summary>
    public static string? Check(Stream stream, int maxEntries, ArrayPool<byte> pool, CancellationToken token)
    {
        long length = stream.Length;
        if (length < EndOfCentralDirectorySize)
            return Malformed;

        int tailLength = (int)Math.Min(length, EndOfCentralDirectorySize + ushort.MaxValue);
        long tailStart = length - tailLength;
        byte[] tail = pool.Rent(tailLength);
        try
        {
            stream.Position = tailStart;
            stream.ReadExactly(tail, 0, tailLength);

            // Same rule as ZipArchive: the record closest to the end of the file wins.
            int eocd = -1;
            for (int i = tailLength - EndOfCentralDirectorySize; i >= 0; i--)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(i)) == EndOfCentralDirectorySignature)
                {
                    eocd = i;
                    break;
                }
            }
            if (eocd < 0)
                return Malformed;

            long declaredEntries = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocd + 10));
            long centralDirectoryOffset = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(eocd + 16));
            bool zip64 = declaredEntries == ushort.MaxValue
                || centralDirectoryOffset == uint.MaxValue
                || BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(eocd + 4)) == ushort.MaxValue;

            if (zip64)
            {
                long locatorPosition = tailStart + eocd - Zip64LocatorSize;
                if (locatorPosition < 0)
                    return Malformed;

                Span<byte> locator = stackalloc byte[Zip64LocatorSize];
                stream.Position = locatorPosition;
                stream.ReadExactly(locator);
                if (BinaryPrimitives.ReadUInt32LittleEndian(locator) != Zip64LocatorSignature)
                    return Malformed;

                ulong recordPosition = BinaryPrimitives.ReadUInt64LittleEndian(locator[8..]);
                if (recordPosition > (ulong)(length - Zip64EndOfCentralDirectorySize))
                    return Malformed;

                Span<byte> record = stackalloc byte[Zip64EndOfCentralDirectorySize];
                stream.Position = (long)recordPosition;
                stream.ReadExactly(record);
                if (BinaryPrimitives.ReadUInt32LittleEndian(record) != Zip64EndOfCentralDirectorySignature)
                    return Malformed;

                ulong entries64 = BinaryPrimitives.ReadUInt64LittleEndian(record[32..]);
                ulong offset64 = BinaryPrimitives.ReadUInt64LittleEndian(record[48..]);
                if (entries64 > (ulong)maxEntries)
                    return TooManyEntries;
                if (offset64 > (ulong)length)
                    return Malformed;
                declaredEntries = (long)entries64;
                centralDirectoryOffset = (long)offset64;
            }

            if (declaredEntries > maxEntries)
                return TooManyEntries;
            if (centralDirectoryOffset > length)
                return Malformed;

            // Walk the records exactly as ZipArchive does: until the signature no longer matches. They are read in
            // blocks, because a file on disk may not be buffered and a directory can have 65,535 records.
            long position = centralDirectoryOffset;
            long blockStart = 0;
            int blockLength = 0; // the buffer is free from here on; its first block is read below
            for (long count = 0; position <= length - CentralHeaderSize;)
            {
                if ((count & 0xFFF) == 0)
                    token.ThrowIfCancellationRequested();

                if (position + CentralHeaderSize > blockStart + blockLength)
                {
                    blockStart = position;
                    blockLength = (int)Math.Min(tail.Length, length - position);
                    stream.Position = position;
                    stream.ReadExactly(tail, 0, blockLength);
                }

                var header = tail.AsSpan((int)(position - blockStart), CentralHeaderSize);
                if (BinaryPrimitives.ReadUInt32LittleEndian(header) != CentralHeaderSignature)
                    break;

                if (++count > maxEntries)
                    return TooManyEntries;

                position += CentralHeaderSize
                    + BinaryPrimitives.ReadUInt16LittleEndian(header[28..])
                    + BinaryPrimitives.ReadUInt16LittleEndian(header[30..])
                    + BinaryPrimitives.ReadUInt16LittleEndian(header[32..]);
            }

            return null;
        }
        finally
        {
            pool.Return(tail, clearArray: true);
        }
    }

    /// <summary>
    /// True when a ZIP reader would find an archive in this file. ZIP readers look for the directory from the end of
    /// the file, so an archive counts wherever it sits — even inside a PDF stream, where its bytes look like data.
    /// </summary>
    public static bool HasDirectory(Stream stream, ArrayPool<byte> pool)
    {
        long length = stream.Length;
        int tailLength = (int)Math.Min(length, EndOfCentralDirectorySize + ushort.MaxValue);
        long tailStart = length - tailLength;
        byte[] tail = pool.Rent(Math.Max(1, tailLength));
        try
        {
            stream.Position = tailStart;
            stream.ReadExactly(tail, 0, tailLength);
            for (int i = tailLength - EndOfCentralDirectorySize; i >= 0; i--)
            {
                var record = tail.AsSpan(i, EndOfCentralDirectorySize);
                if (BinaryPrimitives.ReadUInt32LittleEndian(record) != EndOfCentralDirectorySignature)
                    continue;

                // The signature alone can be chance; a directory where the record says it is cannot. Readers accept
                // the offset as written, or counted back from the record when other data comes before the archive.
                long size = BinaryPrimitives.ReadUInt32LittleEndian(record[12..]);
                long offset = BinaryPrimitives.ReadUInt32LittleEndian(record[16..]);
                if (offset == uint.MaxValue || IsCentralHeader(stream, offset) || IsCentralHeader(stream, tailStart + i - size))
                    return true;
            }
            return false;
        }
        finally
        {
            pool.Return(tail, clearArray: true);
        }
    }

    private static bool IsCentralHeader(Stream stream, long position)
    {
        if (position < 0 || position > stream.Length - CentralHeaderSize)
            return false;
        Span<byte> signature = stackalloc byte[4];
        stream.Position = position;
        stream.ReadExactly(signature);
        return BinaryPrimitives.ReadUInt32LittleEndian(signature) == CentralHeaderSignature;
    }

    internal const string Malformed = "Package is not a well-formed ZIP archive.";

    internal const string TooManyEntries = "Package contains excessive number of parts.";
}
