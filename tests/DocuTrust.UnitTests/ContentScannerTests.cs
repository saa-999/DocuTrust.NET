using DocuTrust.Core.Abstractions;
using DocuTrust.Core.Models;
using DocuTrust.Core.Services;
using DocuTrust.Exceptions;
using DocuTrust.Extensions;
using DocuTrust.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>The public content scanner: it picks the scan from the bytes, and nothing it cannot scan is clean.</summary>
public class ContentScannerTests
{
    private static readonly byte[] CleanPdf = PdfTextExtractionTests.PdfWithText("hello");
    private static readonly byte[] ScriptPdf = PdfFixtures.WithCatalog("/OpenAction 4 0 R", "<< /S /JavaScript /JS (app.alert\\(1\\)) >>");
    private static readonly byte[] Png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52];

    private static Task<DocuTrustFileCheckResult> Scan(byte[] content, string name = "upload.bin", DocuTrustScanOptions? options = null)
        => new DocuTrustContentScanner(options ?? new DocuTrustScanOptions()).ScanAsync(TestFiles.FormFile(content, name));

    public static TheoryData<string, byte[]> CleanFiles => new()
    {
        { "pdf", CleanPdf },
        { "docx", OoxmlBuilder.Word().Build() },
        { "xlsx", OoxmlBuilder.Excel().Build() },
        { "pptx", OoxmlBuilder.PowerPoint().Build() },
        { "doc", CfbBuilder.Word().Build() },
    };

    public static TheoryData<string, byte[]> ActiveFiles => new()
    {
        { "pdf with a script", ScriptPdf },
        { "docx with macros", OoxmlBuilder.Word(macroEnabled: true).Build() },
        { "doc with macros", CfbBuilder.Word().Storage("Macros").Build() },
    };

    [Theory]
    [MemberData(nameof(CleanFiles))]
    public async Task Scan_CleanDocument_IsClean(string kind, byte[] content)
    {
        var result = await Scan(content);

        Assert.True(result.IsClean, $"{kind}: {result.Message}");
        Assert.True(result.IsScanned);
    }

    [Theory]
    [MemberData(nameof(ActiveFiles))]
    public async Task Scan_DocumentWithActiveContent_IsNotClean(string kind, byte[] content)
    {
        var result = await Scan(content);

        Assert.False(result.IsClean, kind);
        Assert.True(result.IsScanned);
    }

    [Fact]
    public async Task Scan_MisleadingFileName_DoesNotChangeTheVerdict()
    {
        var result = await Scan(ScriptPdf, "report.docx");

        Assert.False(result.IsClean);
        Assert.Contains("JavaScript", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Scan_FileOfAnotherType_IsNotScannedAndNotClean()
    {
        var result = await Scan(Png, "photo.png");

        Assert.False(result.IsClean);
        Assert.False(result.IsScanned);
    }

    [Fact]
    public async Task Scan_EmptyFile_IsNotClean()
    {
        Assert.False((await Scan([])).IsClean);
    }

    [Fact]
    public async Task Scan_OfficeFileWithAPdfHeaderInside_IsRefused()
    {
        using var output = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(output, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        using (var entry = zip.CreateEntry("a.txt", System.IO.Compression.CompressionLevel.NoCompression).Open())
            entry.Write(ScriptPdf);

        var result = await Scan(output.ToArray(), "a.docx");

        Assert.False(result.IsClean);
        Assert.Contains("at the same time", result.Message);
    }

    [Fact]
    public async Task Scan_FileAboveTheConfiguredSize_IsNotScanned()
    {
        var result = await Scan(CleanPdf, options: new DocuTrustScanOptions { MaxFileSizeBytes = CleanPdf.Length - 1 });

        Assert.False(result.IsClean);
        Assert.False(result.IsScanned);
        Assert.Contains("size limit", result.Message);
    }

    [Fact]
    public async Task Scan_PackageAboveTheConfiguredDecompressedSize_IsRefused()
    {
        var content = OoxmlBuilder.Word().Part("word/media/image1.emf", new byte[200_000]).Build();

        var result = await Scan(content, options: new DocuTrustScanOptions { MaxDecompressedBytes = 100_000 });

        Assert.False(result.IsClean);
        Assert.Contains("decompressed size", result.Message);
    }

    [Fact]
    public async Task Scan_ConfiguredTimeRunsOut_IsNotScanned()
    {
        // Every read takes far longer than the whole scan may, so the result does not depend on the machine.
        var file = new StreamFormFile(() => new SlowStream(CleanPdf, TimeSpan.FromSeconds(30), 16), CleanPdf.Length);
        var scanner = new DocuTrustContentScanner(new DocuTrustScanOptions { ScanTimeout = TimeSpan.FromMilliseconds(50) });

        var result = await scanner.ScanAsync(file);

        Assert.False(result.IsClean);
        Assert.False(result.IsScanned);
        Assert.Contains("time limit", result.Message);
    }

    [Fact]
    public async Task ScanStream_PositionInTheMiddle_ScansTheWholeStreamAndRestoresThePosition()
    {
        using var stream = new MemoryStream(ScriptPdf);
        stream.Position = 100;

        var result = await new DocuTrustContentScanner().ScanAsync(stream);

        Assert.Contains("JavaScript", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(100, stream.Position);
        Assert.True(stream.CanRead, "the caller's stream was closed");
    }

    [Fact]
    public async Task ScanStream_NonSeekable_IsNotScanned()
    {
        using var stream = new TrickleStream(CleanPdf, seekable: false);

        var result = await new DocuTrustContentScanner().ScanAsync(stream);

        Assert.False(result.IsClean);
        Assert.False(result.IsScanned);
    }

    [Fact]
    public async Task Scan_NullInput_ThrowsValidationException()
    {
        var scanner = new DocuTrustContentScanner();

        await Assert.ThrowsAsync<DocuTrustValidationException>(() => scanner.ScanAsync((Stream)null!));
        await Assert.ThrowsAsync<DocuTrustValidationException>(() => scanner.ScanAsync((Microsoft.AspNetCore.Http.IFormFile)null!));
    }

    [Fact]
    public async Task Scan_FileThatCannotBeRead_ThrowsValidationException()
    {
        var file = new StreamFormFile(() => throw new IOException("disk"), 100);

        await Assert.ThrowsAsync<DocuTrustValidationException>(() => new DocuTrustContentScanner().ScanAsync(file));
    }

    [Fact]
    public async Task Scan_CancelledToken_ThrowsOperationCanceledException()
    {
        var cancelled = new CancellationToken(canceled: true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new DocuTrustContentScanner().ScanAsync(TestFiles.FormFile(CleanPdf), cancelled));
    }

    [Fact]
    public async Task AddDocuTrust_WithOptions_RegistersAScannerThatUsesThem()
    {
        using var provider = new ServiceCollection().AddDocuTrust(o => o.MaxFileSizeBytes = 10).BuildServiceProvider();

        var result = await provider.GetRequiredService<IDocuTrustContentScanner>().ScanAsync(TestFiles.FormFile(CleanPdf));

        Assert.Contains("size limit", result.Message);
    }

    [Fact]
    public async Task AddDocuTrust_WithoutOptions_RegistersBothServices()
    {
        using var provider = new ServiceCollection().AddDocuTrust().BuildServiceProvider(validateScopes: true);
        using var scope = provider.CreateScope();

        var type = await scope.ServiceProvider.GetRequiredService<IDocuTrustFileValidator>().ValidateFileAsync(TestFiles.FormFile(CleanPdf, "a.pdf"), ".pdf");
        var scan = await scope.ServiceProvider.GetRequiredService<IDocuTrustContentScanner>().ScanAsync(TestFiles.FormFile(CleanPdf));

        Assert.True(type.IsValid);
        Assert.True(scan.IsClean);
    }

    [Fact]
    public void Options_ValuesThatWouldDisableALimit_AreRejected()
    {
        var options = new DocuTrustScanOptions();

        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxFileSizeBytes = 0);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxFileSizeBytes = long.MaxValue);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxDecompressedBytes = -1);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ScanTimeout = TimeSpan.Zero);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ScanTimeout = Timeout.InfiniteTimeSpan);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ScanTimeout = TimeSpan.MaxValue);
    }
}
