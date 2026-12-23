using System.Runtime.CompilerServices;
using System.Text;
using DocuTrust.Core.Scanning;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>DT-062 and DT-063: the view of the file that PdfPig gets, and the limits enforced while it reads.</summary>
public class PdfParserStreamTests
{
    private const string Content = "0123456789";

    private static readonly BytePatch[] Patches = [new(2, (byte)'x'), new(7, (byte)'y')];

    private static PdfParserStream Open(string content = Content, CancellationToken token = default, params long[] plainObjectStreams)
        => new(new MemoryStream(Encoding.Latin1.GetBytes(content)), Patches, token, plainObjectStreams.ToHashSet());

    private static string ReadByteByByte(Stream stream)
    {
        var text = new StringBuilder();
        for (int b = stream.ReadByte(); b >= 0; b = stream.ReadByte())
            text.Append((char)b);
        return text.ToString();
    }

    private static string ReadBlock(Stream stream, int length)
    {
        var buffer = new byte[length];
        return Encoding.Latin1.GetString(buffer, 0, stream.Read(buffer));
    }

    [Fact]
    public void ReadByte_ShowsThePatches()
    {
        using var stream = Open();

        var text = ReadByteByByte(stream);

        Assert.Equal("01x3456y89", text);
    }

    [Fact]
    public void Read_ReturnsStreamDataUnchanged()
    {
        using var stream = Open();

        var text = ReadBlock(stream, 100);

        Assert.Equal(Content, text);
    }

    [Fact]
    public void Read_OfAPlainObjectStream_ShowsThePatches()
    {
        using var stream = Open(plainObjectStreams: 1);
        stream.Position = 1;

        var text = ReadBlock(stream, 5);

        Assert.Equal("1x345", text);
    }

    [Fact]
    public void MixedReads_ContinueWhereTheLastOneStopped()
    {
        using var stream = Open();

        var text = $"{(char)stream.ReadByte()}{ReadBlock(stream, 3)}{(char)stream.ReadByte()}";

        Assert.Equal("01234", text);
        Assert.Equal(5, stream.Position);
    }

    [Fact]
    public void LargeFile_IsReadCorrectlyAcrossBlocks()
    {
        var content = "abc" + string.Concat(Enumerable.Range(0, 5_000).Select(i => $"{i},"));
        using var stream = Open(content);

        var text = ReadByteByByte(stream);

        Assert.Equal("abx" + content[3..7] + "y" + content[8..], text);
    }

    [Theory]
    [InlineData(SeekOrigin.Begin, 4, '4')]
    [InlineData(SeekOrigin.Current, 3, '3')]
    [InlineData(SeekOrigin.End, -1, '9')]
    public void Seek_MovesToThePosition(SeekOrigin origin, long offset, char expected)
    {
        using var stream = Open();

        stream.Seek(offset, origin);

        Assert.Equal(expected, (char)stream.ReadByte());
    }

    [Fact]
    public void CancelledScan_StopsTheReader()
    {
        using var stream = Open(token: new CancellationToken(canceled: true));

        Assert.Throws<OperationCanceledException>(() => stream.Position = 3);
    }

    [Fact]
    public void AlmostFullStack_StopsTheReader()
    {
        using var stream = Open();

        // Goes as deep as .NET considers safe, so the test cannot overflow the stack itself.
        var error = Assert.Throws<ScanLimitExceededException>(() => MoveAtTheDeepestSafeLevel(stream));

        Assert.Equal(error.Message, stream.Violation);
    }

    [Fact]
    public void AfterAViolation_EveryFurtherUseFails()
    {
        using var stream = Open();
        Assert.Throws<ScanLimitExceededException>(() => MoveAtTheDeepestSafeLevel(stream));

        Assert.Throws<ScanLimitExceededException>(() => stream.Position = 0);
    }

    [Fact]
    public void Disposed_CannotBeRead()
    {
        var stream = Open();
        stream.Dispose();

        Assert.Throws<ObjectDisposedException>(() => stream.ReadByte());
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void MoveAtTheDeepestSafeLevel(PdfParserStream stream)
    {
        if (RuntimeHelpers.TryEnsureSufficientExecutionStack())
            MoveAtTheDeepestSafeLevel(stream);
        stream.Position = 1;
    }
}
