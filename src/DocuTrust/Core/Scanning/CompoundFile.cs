using System.Buffers.Binary;
using System.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>One storage or stream in a compound file.</summary>
internal readonly record struct CompoundFileEntry(string Name, bool IsStorage, Guid ClassId, uint StartSector, long Size);

/// <summary>
/// Bounded reader for the Compound File Binary format (MS-CFB), the container of .doc, .xls, .ppt and OLE objects: a
/// small file system whose files are chains of sectors linked through an allocation table.
/// </summary>
/// <remarks>
/// <para>Chains are followed by counting steps. A chain cannot be longer than the table that links it, so one that
/// takes more steps has visited a sector twice and is a loop (pigeonhole principle). That needs one integer where a
/// set of visited sectors would grow with the file.</para>
/// <para>Memory is bounded by the file's real size, never by a size it declares: the allocation table holds at most
/// one number per sector, and opening streams spends a budget that only overlapping streams can exhaust.</para>
/// </remarks>
internal sealed class CompoundFile
{
    private const uint LastRegularSector = 0xFFFFFFFA;
    private const uint EndOfChain = 0xFFFFFFFE;
    private const uint FreeSector = 0xFFFFFFFF;
    private const int HeaderSize = 512;
    private const int HeaderFatSectors = 109;
    private const int DirectoryEntrySize = 128;
    private const int MiniSectorShift = 6;
    private const int MiniStreamCutoff = 4096;

    // Object types of a directory entry (MS-CFB §2.6.1).
    private const byte UnusedType = 0;
    private const byte StorageType = 1;
    private const byte StreamType = 2;
    private const byte RootType = 5;

    /// <summary>Office writes a few dozen entries, or a few thousand with many embedded objects.</summary>
    private const int MaxDirectoryEntries = 1 << 16;

    private readonly Stream _stream;
    private readonly long _length;
    private readonly int _sectorShift;
    private readonly uint[] _fat;
    private readonly List<CompoundFileEntry> _entries = new();
    private readonly uint _firstMiniFatSector;
    private uint[]? _miniFat;
    private uint[]? _miniStreamSectors;
    private long _stepsLeft;

    /// <summary>Reads the allocation table and the directory. The stream must be seekable and stay open.</summary>
    /// <exception cref="InvalidDataException">The file is damaged, or built to look valid to only some readers.</exception>
    public CompoundFile(Stream stream, CancellationToken token)
    {
        _stream = stream;
        _length = stream.Length;

        Span<byte> header = stackalloc byte[HeaderSize];
        if (_length < HeaderSize)
            throw Damaged();
        ReadAt(0, header);

        _sectorShift = BinaryPrimitives.ReadUInt16LittleEndian(header[30..]);
        // The format allows one value for each of these. A reader that trusts another value and one that ignores it
        // would take the same stream from different places.
        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(header[26..]);
        if ((version, _sectorShift) is not ((3, 9) or (4, 12))
            || BinaryPrimitives.ReadUInt16LittleEndian(header[32..]) != MiniSectorShift
            || BinaryPrimitives.ReadUInt32LittleEndian(header[56..]) != MiniStreamCutoff)
            throw Damaged();
        _firstMiniFatSector = BinaryPrimitives.ReadUInt32LittleEndian(header[60..]);

        _fat = ReadFat(header, token);
        // Streams never share sectors, so opening each of them a few times stays well below this.
        _stepsLeft = 8L * _fat.Length + 4096;
        ReadDirectory(BinaryPrimitives.ReadUInt32LittleEndian(header[48..]), token);
    }

    /// <summary>
    /// Every storage and stream in the directory, whether or not the directory tree links to it: a reader that repairs
    /// files could still find it. The root storage comes first.
    /// </summary>
    public IReadOnlyList<CompoundFileEntry> Entries => _entries;

    private int SectorSize => 1 << _sectorShift;

    /// <summary>Opens a stream for reading at any position.</summary>
    public CompoundFileStream Open(CompoundFileEntry entry)
    {
        if (entry.Size == 0)
            return new CompoundFileStream(this, [], 0, 0, 0);

        bool mini = entry.Size < MiniStreamCutoff;
        if (mini)
            LoadMiniStream();
        int shift = mini ? MiniSectorShift : _sectorShift;
        var sectors = ReadChain(mini ? _miniFat! : _fat, entry.StartSector, ((entry.Size - 1) >> shift) + 1);
        // A stream that claims more than its chain holds ends where the chain ends.
        long size = Math.Min(entry.Size, (long)sectors.Length << shift);
        return new CompoundFileStream(this, sectors, shift, 0, size);
    }

    /// <summary>Reads the first bytes of a stream without following its chain. Returns how many there were.</summary>
    public int ReadStart(CompoundFileEntry entry, Span<byte> destination)
    {
        int count = (int)Math.Min(entry.Size, Math.Min(destination.Length, 1 << MiniSectorShift));
        if (count == 0)
            return 0;
        bool mini = entry.Size < MiniStreamCutoff;
        if (mini)
            LoadMiniStream();
        ReadSector(entry.StartSector, mini ? MiniSectorShift : _sectorShift, 0, destination[..count]);
        return count;
    }

    /// <summary>Reads part of one sector, or of one 64-byte mini sector. Bytes missing at the end of the file are zero.</summary>
    internal void ReadSector(uint sector, int shift, int offset, Span<byte> destination)
    {
        if (shift == MiniSectorShift)
        {
            // Mini sectors live inside the root entry's stream, which is an ordinary chain.
            long position = ((long)sector << MiniSectorShift) + offset;
            long index = position >> _sectorShift;
            if (index >= _miniStreamSectors!.Length)
                throw Damaged();
            sector = _miniStreamSectors[index];
            offset = (int)(position & (SectorSize - 1));
        }
        if (sector > LastRegularSector)
            throw Damaged();
        ReadAt((((long)sector + 1) << _sectorShift) + offset, destination);
    }

    private void ReadAt(long position, Span<byte> destination)
    {
        if (position >= _length)
            throw Damaged();
        _stream.Position = position;
        int read = _stream.ReadAtLeast(destination, destination.Length, throwOnEndOfStream: false);
        destination[read..].Clear(); // some writers cut off the padding of the last sector
    }

    private uint[] ReadFat(ReadOnlySpan<byte> header, CancellationToken token)
    {
        // Entries beyond the last sector of the file describe nothing, so the table is never larger than this.
        long sectorCount = (_length - 1) >> _sectorShift;
        var fat = new List<uint>();
        var sector = new byte[SectorSize];
        bool ended = false;

        void Append(uint fatSector)
        {
            // Table sectors are numbered by their place in this list. Skipping a hole would shift the numbers after it
            // and show other content than Office sees.
            if (fatSector > LastRegularSector)
                ended = true;
            else if (ended)
                throw Damaged();
            if (ended || fat.Count >= sectorCount)
                return;
            ReadSector(fatSector, _sectorShift, 0, sector);
            for (int i = 0; i < sector.Length && fat.Count < sectorCount; i += 4)
                fat.Add(BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(i)));
        }

        for (int i = 0; i < HeaderFatSectors; i++)
            Append(BinaryPrimitives.ReadUInt32LittleEndian(header[(76 + i * 4)..]));

        // Large files list their further table sectors in a chain of its own; its last number is the next link.
        var list = new byte[SectorSize];
        uint next = BinaryPrimitives.ReadUInt32LittleEndian(header[68..]);
        for (long steps = 0; next <= LastRegularSector && fat.Count < sectorCount; steps++)
        {
            token.ThrowIfCancellationRequested();
            if (steps > sectorCount)
                throw Damaged();
            ReadSector(next, _sectorShift, 0, list);
            for (int i = 0; i < list.Length - 4; i += 4)
                Append(BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(i)));
            next = BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(list.Length - 4));
        }
        return fat.ToArray();
    }

    private void ReadDirectory(uint firstSector, CancellationToken token)
    {
        var sector = new byte[SectorSize];
        int slots = 0;
        long steps = 0;
        for (uint next = firstSector; next != EndOfChain; next = _fat[next])
        {
            token.ThrowIfCancellationRequested();
            if (next >= _fat.Length || ++steps > _fat.Length || (slots += SectorSize / DirectoryEntrySize) > MaxDirectoryEntries)
                throw Damaged();
            ReadSector(next, _sectorShift, 0, sector);
            for (int i = 0; i < sector.Length; i += DirectoryEntrySize)
                AddEntry(sector.AsSpan(i, DirectoryEntrySize));
        }
        if (_entries.Count == 0)
            throw Damaged();
    }

    private void AddEntry(ReadOnlySpan<byte> slot)
    {
        byte type = slot[66];
        bool isFirst = _entries.Count == 0;
        if (type == UnusedType && !isFirst)
            return;
        // The root is the first slot and nothing else is; it says where the small streams are.
        if (type is not (StorageType or StreamType or RootType) || isFirst != (type == RootType))
            throw Damaged();

        // The length counts the terminating zero. Office reads the name up to that zero, so a wrong length hides nothing.
        var name = Encoding.Unicode.GetString(slot[..64]);
        int end = name.IndexOf('\0');
        if (end >= 0)
            name = name[..end];

        // Version 3 files use 32-bit sizes; their upper half may hold garbage (MS-CFB §2.6.1).
        ulong size = BinaryPrimitives.ReadUInt64LittleEndian(slot[120..]);
        if (_sectorShift == 9)
            size = (uint)size;
        _entries.Add(new CompoundFileEntry(name, type != StreamType, new Guid(slot.Slice(80, 16)),
            BinaryPrimitives.ReadUInt32LittleEndian(slot[116..]), (long)Math.Min(size, (ulong)_length)));
    }

    private void LoadMiniStream()
    {
        if (_miniFat != null)
            return;

        var root = _entries[0];
        _miniStreamSectors = root.Size == 0 ? [] : ReadChain(_fat, root.StartSector, ((root.Size - 1) >> _sectorShift) + 1);

        // One number per mini sector; anything beyond the mini stream describes nothing.
        long miniSectors = (long)_miniStreamSectors.Length << (_sectorShift - MiniSectorShift);
        long tableSectors = (miniSectors * 4 + SectorSize - 1) >> _sectorShift;
        var table = tableSectors == 0 || _firstMiniFatSector > LastRegularSector ? [] : ReadChain(_fat, _firstMiniFatSector, tableSectors);
        var miniFat = new uint[(table.Length << _sectorShift) / 4];
        var sector = new byte[SectorSize];
        for (int t = 0; t < table.Length; t++)
        {
            ReadSector(table[t], _sectorShift, 0, sector);
            for (int i = 0; i < sector.Length; i += 4)
                miniFat[((t << _sectorShift) + i) / 4] = BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(i));
        }
        _miniFat = miniFat;
    }

    /// <summary>Lists the sectors of a chain, at most <paramref name="maxCount"/> of them.</summary>
    private uint[] ReadChain(uint[] table, uint start, long maxCount)
    {
        var sectors = new List<uint>();
        for (uint next = start; next != EndOfChain && next != FreeSector && sectors.Count < maxCount; next = table[next])
        {
            // The list never outgrows the table: a longer chain repeats a sector.
            if (next >= table.Length || sectors.Count >= table.Length || --_stepsLeft < 0)
                throw Damaged();
            sectors.Add(next);
        }
        return sectors.ToArray();
    }

    private static InvalidDataException Damaged() => new("The compound file is damaged.");
}

/// <summary>Read-only view of one stream in a <see cref="CompoundFile"/>, or of a part of it.</summary>
internal sealed class CompoundFileStream : Stream
{
    private readonly CompoundFile _file;
    private readonly uint[] _sectors;
    private readonly int _shift;
    private readonly long _start;
    private readonly long _length;
    private long _position;

    internal CompoundFileStream(CompoundFile file, uint[] sectors, int shift, long start, long length)
    {
        _file = file;
        _sectors = sectors;
        _shift = shift;
        _start = start;
        _length = length;
    }

    /// <summary>A view of part of this stream. It shares the sector list, so making one costs nothing.</summary>
    public CompoundFileStream Slice(long offset, long length)
    {
        offset = Math.Clamp(offset, 0, _length);
        return new CompoundFileStream(_file, _sectors, _shift, _start + offset, Math.Clamp(length, 0, _length - offset));
    }

    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override long Length => _length;

    public override long Position
    {
        get => _position;
        set => _position = Math.Max(0, value);
    }

    public override int Read(Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length && _position < _length)
        {
            long at = _start + _position;
            int offset = (int)(at & ((1L << _shift) - 1));
            int count = (int)Math.Min(Math.Min(buffer.Length - total, _length - _position), (1 << _shift) - offset);
            _file.ReadSector(_sectors[at >> _shift], _shift, offset, buffer.Slice(total, count));
            _position += count;
            total += count;
        }
        return total;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    // The bytes come from an upload that is already in memory or in a temporary file.
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Read(buffer.Span));
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override long Seek(long offset, SeekOrigin origin) => Position = origin switch
    {
        SeekOrigin.Begin => offset,
        SeekOrigin.Current => _position + offset,
        _ => _length + offset,
    };

    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
