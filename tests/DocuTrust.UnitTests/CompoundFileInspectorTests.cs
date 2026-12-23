using System.Buffers;
using System.Buffers.Binary;
using DocuTrust.Core.Scanning;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// The compound-file reader on damaged and hostile files (DT-015, DT-057): it always ends, it never reads more than
/// it needs, and whatever it cannot follow is unreadable rather than clean.
/// </summary>
public class CompoundFileInspectorTests
{
    private const int SectorSize = 512;
    private const int DirectoryEntrySize = 128;
    private const uint FreeSector = 0xFFFFFFFF;

    // Offsets in the header (MS-CFB §2.2).
    private const int FirstDirectorySector = 48;
    private const int FirstMiniFatSector = 60;
    private const int FirstFatListSector = 68;
    private const int FatList = 76;

    private static Task<CompoundFileVerdict> Inspect(byte[] content) => Inspect(new MemoryStream(content));

    private static Task<CompoundFileVerdict> Inspect(Stream stream)
        => CompoundFileInspector.InspectAsync(stream, mustBeDocument: true, maxEmbedded: 100, ArrayPool<byte>.Shared, CancellationToken.None);

    [Fact]
    public async Task Inspect_LargeEncryptedWordStream_ReadsOnlyThePrefix()
    {
        var fib = new byte[8 * 1024 * 1024];
        BinaryPrimitives.WriteUInt16LittleEndian(fib, 0xA5EC);
        BinaryPrimitives.WriteUInt16LittleEndian(fib.AsSpan(10), 0x0100);
        using var stream = new CountingStream(new CfbBuilder().Stream("WordDocument", fib).Build());

        var verdict = await Inspect(stream);

        Assert.Equal(CompoundFileStatus.Encrypted, verdict.Status);
        Assert.True(stream.BytesRead < 1024 * 1024, $"read {stream.BytesRead} bytes");
    }

    [Fact]
    public async Task Inspect_GarbageAfterMagic_IsUnreadable()
    {
        Assert.Equal(CompoundFileStatus.Unreadable, (await Inspect(TestFiles.Cfb(8192))).Status);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(511)]
    [InlineData(512)]
    [InlineData(1024)]
    public async Task Inspect_FileCutOffEarly_IsUnreadable(int length)
    {
        var content = CfbBuilder.Word().Build().AsSpan(0, length).ToArray();

        Assert.Equal(CompoundFileStatus.Unreadable, (await Inspect(content)).Status);
    }

    [Fact]
    public async Task Inspect_PaddingOfTheLastSectorMissing_IsTolerated()
    {
        var content = CfbBuilder.Word().Build();

        var verdict = await Inspect(content[..^100]);

        Assert.Equal(CompoundFileStatus.Inspected, verdict.Status);
        Assert.Null(verdict.Threat);
    }

    [Fact]
    public async Task Inspect_DirectoryChainThatLoops_IsUnreadable()
    {
        var content = CfbBuilder.Word().Build();
        uint directory = Read(content, FirstDirectorySector);
        Write(content, FatEntry(directory), directory);

        Assert.Equal(CompoundFileStatus.Unreadable, (await Inspect(content)).Status);
    }

    [Fact]
    public async Task Inspect_StreamChainThatLoops_ReadsNoMoreThanTheDeclaredSize()
    {
        var content = CfbBuilder.Word(new byte[60_000]).Build();
        uint firstSector = Read(content, DirectoryEntry(content, 1) + 116);
        Write(content, FatEntry(firstSector + 1), firstSector);
        using var stream = new CountingStream(content);

        await Inspect(stream);

        Assert.True(stream.BytesRead < 2 * content.Length, $"read {stream.BytesRead} bytes of {content.Length}");
    }

    [Fact]
    public async Task Inspect_MiniStreamChainThatLoops_ReadsNoMoreThanTheDeclaredSize()
    {
        var content = CfbBuilder.Word(new byte[3000]).Build();
        int miniFat = SectorOffset(Read(content, FirstMiniFatSector));
        for (int i = 0; i < SectorSize / 4; i++)
            Write(content, miniFat + i * 4, 0);
        using var stream = new CountingStream(content);

        await Inspect(stream);

        Assert.True(stream.BytesRead < 2 * content.Length, $"read {stream.BytesRead} bytes of {content.Length}");
    }

    [Fact]
    public async Task Inspect_FileWhoseFatNeedsItsOwnList_IsReadToTheEnd()
    {
        byte[] text = [.. new byte[9 * 1024 * 1024], .. TestFiles.Ascii("\u0013DDEAUTO cmd.exe \u0015")];

        var verdict = await Inspect(CfbBuilder.Word(text).Build());

        Assert.Equal(CompoundFileStatus.Inspected, verdict.Status);
        Assert.NotNull(verdict.Threat);
    }

    [Fact]
    public async Task Inspect_FatListThatLoops_IsUnreadable()
    {
        var content = CfbBuilder.Word(new byte[200_000]).Build();
        uint listSector = (uint)(content.Length / SectorSize - 1);
        Array.Resize(ref content, content.Length + SectorSize);
        content.AsSpan(content.Length - SectorSize).Fill(0xFF);
        Write(content, content.Length - 4, listSector);
        Write(content, FirstFatListSector, listSector);
        for (int i = 1; i < 109; i++)
            Write(content, FatList + i * 4, FreeSector);

        Assert.Equal(CompoundFileStatus.Unreadable, (await Inspect(content)).Status);
    }

    [Fact]
    public async Task Inspect_HoleInTheFatList_IsUnreadable()
    {
        var content = CfbBuilder.Word().Build();
        Write(content, FatList + 4, FreeSector);
        Write(content, FatList + 8, Read(content, FatList));

        Assert.Equal(CompoundFileStatus.Unreadable, (await Inspect(content)).Status);
    }

    [Theory]
    [InlineData(0, 0)] // the first slot must be the root
    [InlineData(0, 1)]
    [InlineData(1, 5)] // and no other slot may be
    [InlineData(1, 9)] // unknown type
    public async Task Inspect_DirectoryEntryOfAnUnexpectedType_IsUnreadable(int slot, byte type)
    {
        var content = CfbBuilder.Word().Build();
        content[DirectoryEntry(content, slot) + 66] = type;

        Assert.Equal(CompoundFileStatus.Unreadable, (await Inspect(content)).Status);
    }

    [Fact]
    public async Task Inspect_ManyStreamsThatShareTheSameSectors_EndsWithoutReadingThemAll()
    {
        const int streams = 5000;
        var builder = CfbBuilder.Word(new byte[400_000]);
        for (int i = 0; i < streams; i++)
            builder.Stream("Book", new byte[1]);
        var content = builder.Build();
        uint shared = Read(content, DirectoryEntry(content, 1) + 116);
        for (int i = 0; i < streams; i++)
        {
            int entry = DirectoryEntry(content, i + 2);
            Write(content, entry + 116, shared);
            Write(content, entry + 120, 400_000);
        }
        using var stream = new CountingStream(content);

        var verdict = await Inspect(stream);

        Assert.Equal(CompoundFileStatus.Unreadable, verdict.Status);
        Assert.True(stream.BytesRead < 10L * content.Length, $"read {stream.BytesRead} bytes of {content.Length}");
    }

    [Fact]
    public async Task Inspect_RandomDamage_NeverThrowsAndNeverHangs()
    {
        var original = CfbBuilder.Word(new byte[20_000]).Stream("1Table", new byte[3000]).Storage("ObjectPool").Build();
        var random = new Random(12345);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        for (int round = 0; round < 3000; round++)
        {
            var content = (byte[])original.Clone();
            for (int i = 0; i < 8; i++)
                content[random.Next(8, 4096)] = (byte)random.Next(256);

            await CompoundFileInspector.InspectAsync(new MemoryStream(content), mustBeDocument: true, maxEmbedded: 100, ArrayPool<byte>.Shared, timeout.Token);
        }
    }

    private static int SectorOffset(uint sector) => ((int)sector + 1) * SectorSize;

    private static int FatEntry(uint sector) => SectorOffset(sector / (SectorSize / 4)) + (int)(sector % (SectorSize / 4)) * 4;

    // The builder writes the directory as consecutive sectors.
    private static int DirectoryEntry(byte[] content, int index)
        => SectorOffset(Read(content, FirstDirectorySector)) + index * DirectoryEntrySize;

    private static uint Read(byte[] content, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(content.AsSpan(offset));

    private static void Write(byte[] content, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(offset), value);

    private sealed class CountingStream : MemoryStream
    {
        public CountingStream(byte[] data) : base(data, writable: false) { }

        public long BytesRead { get; private set; }

        // Only the array overload is overridden: for derived types MemoryStream.Read(Span) is routed through
        // Stream.Read(Span) to this method, so overriding both would recurse.
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = base.Read(buffer, offset, count);
            BytesRead += n;
            return n;
        }
    }
}
