using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

// DT-044: FileSignatures opens every ZIP with ZipArchive, which builds an object for each central-directory record.
// A few MB of empty records cost hundreds of MB of memory in a plain "what type is this" call.
public class ValidatorZipDirectoryTests
{
    // One stored entry, then `records` central-directory records that all point at it, closed with Zip64 end records
    // so the declared count matches.
    internal static byte[] ZipWithDirectoryRecords(int records)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write(0x04034b50u); w.Write((ushort)20); w.Write((ushort)0); w.Write((ushort)0);
        w.Write(0u); w.Write(0u); w.Write(0u); w.Write(0u); w.Write((ushort)1); w.Write((ushort)0); w.Write((byte)'a');

        long directoryStart = ms.Position;
        for (int i = 0; i < records; i++)
        {
            w.Write(0x02014b50u); w.Write((ushort)20); w.Write((ushort)20); w.Write((ushort)0); w.Write((ushort)0);
            w.Write(0u); w.Write(0u); w.Write(0u); w.Write(0u);
            w.Write((ushort)1); w.Write((ushort)0); w.Write((ushort)0); w.Write((ushort)0); w.Write((ushort)0);
            w.Write(0u); w.Write(0u); w.Write((byte)'a');
        }
        long directorySize = ms.Position - directoryStart;

        long zip64Record = ms.Position;
        w.Write(0x06064b50u); w.Write(44UL); w.Write((ushort)45); w.Write((ushort)45); w.Write(0u); w.Write(0u);
        w.Write((ulong)records); w.Write((ulong)records); w.Write((ulong)directorySize); w.Write((ulong)directoryStart);
        w.Write(0x07064b50u); w.Write(0u); w.Write((ulong)zip64Record); w.Write(1u);
        w.Write(0x06054b50u); w.Write((ushort)0); w.Write((ushort)0); w.Write((ushort)0xFFFF); w.Write((ushort)0xFFFF);
        w.Write(0xFFFFFFFFu); w.Write(0xFFFFFFFFu); w.Write((ushort)0);
        return ms.ToArray();
    }

    private static readonly byte[] DirectoryBomb = ZipWithDirectoryRecords(70_000);

    [Fact]
    public async Task ValidateFileStreamAsync_HugeCentralDirectory_IsRejectedBeforeParsing()
    {
        var result = await new DocuTrustFileScanner().ValidateFileStreamAsync(new MemoryStream(DirectoryBomb), ".docx", default);

        Assert.False(result.IsValid);
        Assert.Contains("too many entries", result.Message);
    }

    [Fact]
    public async Task ValidateFileAsync_HugeCentralDirectory_IsRejectedBeforeParsing()
    {
        var result = await new DocuTrustFileScanner().ValidateFileAsync(TestFiles.FormFile(DirectoryBomb, "report.docx"), ".docx");

        Assert.False(result.IsValid);
        Assert.Contains("too many entries", result.Message);
    }

    [Fact]
    public async Task PathMethods_HugeCentralDirectory_AreRejectedBeforeParsing()
    {
        var path = Path.Combine(Path.GetTempPath(), $"dt-{Guid.NewGuid():N}.zip");
        await File.WriteAllBytesAsync(path, DirectoryBomb);
        try
        {
            var validator = new DocuTrustFileScanner();
            var validated = await validator.ValidateFilePathAsync(path, ".zip");
            var detected = await validator.GetFileTypeAsync(path);

            Assert.False(validated.IsValid);
            Assert.Contains("too many entries", validated.Message);
            Assert.False(detected.IsValid);
            Assert.Contains("too many entries", detected.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ValidateFileStreamAsync_UnreadableZip_FailsClosed()
    {
        var bytes = new byte[200];
        "PK\u0003\u0004"u8.CopyTo(bytes);

        var result = await new DocuTrustFileScanner().ValidateFileStreamAsync(new MemoryStream(bytes), ".zip", default);

        Assert.False(result.IsValid);
        Assert.Contains("could not be read", result.Message);
    }

    [Fact]
    public async Task ValidateFileStreamAsync_ZipWithManyButAllowedEntries_IsStillValidated()
    {
        var zip = ZipWithDirectoryRecords(1_000);
        using var stream = new MemoryStream(zip);
        stream.Position = 5;

        var result = await new DocuTrustFileScanner().ValidateFileStreamAsync(stream, ".zip", default);

        Assert.True(result.IsValid, result.Message);
        Assert.Equal(5, stream.Position);
    }

    [Fact]
    public async Task ValidateFileStreamAsync_RealDocx_IsStillValidated()
    {
        var docx = OoxmlBuilder.Word().Build();

        var result = await new DocuTrustFileScanner().ValidateFileStreamAsync(new MemoryStream(docx), ".docx", default);

        Assert.True(result.IsValid, result.Message);
    }
}
