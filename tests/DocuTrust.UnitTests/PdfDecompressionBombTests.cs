using System.Buffers;
using System.Text;
using DocuTrust.Core.Models;
using DocuTrust.Core.Scanning;
using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

[CollectionDefinition(nameof(PdfDecompressionBombTests), DisableParallelization = true)]
public class PdfDecompressionBombCollection
{
}

/// <summary>
/// Regression tests for DT-043: compressed PDF streams (object streams, content streams, chained filters) are
/// decoded under a per-stream limit, a per-document budget and a ratio limit, all checked before the decoded
/// bytes are allocated. Runs serially so the allocation measurements are not polluted by other tests.
/// </summary>
[Collection(nameof(PdfDecompressionBombTests))]
public class PdfDecompressionBombTests
{
    private const long OneGigabyte = 1L << 30;
    private const long AllocationCeiling = 200L * 1024 * 1024;

    private static readonly string[] OnePage =
    [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [5 0 R] >>",
    ];

    // ~1 MB on disk, 1 GB once inflated.
    private static readonly Lazy<byte[]> ObjectStreamBomb = new(() => PdfFixtures.BuildWithObjectStream(
        OnePage, ["<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] >>"],
        data => PdfFixtures.Flate(data, OneGigabyte), "/FlateDecode"));

    private static readonly Lazy<byte[]> ContentStreamBomb = new(() =>
        PdfFixtures.WithContentStream(PdfFixtures.Flate("BT ET"u8.ToArray(), OneGigabyte), "/FlateDecode"));

    private static DocuTrustPdfScanner Scanner(PdfScanLimits? limits = null)
        => new(ArrayPool<byte>.Shared, limits ?? PdfScanLimits.Default);

    private static async Task<(DocuTrustFileCheckResult Result, long Allocated)> Measure(Func<Task<DocuTrustFileCheckResult>> scan)
    {
        long before = GC.GetTotalAllocatedBytes(precise: true);
        var result = await scan();
        return (result, GC.GetTotalAllocatedBytes(precise: true) - before);
    }

    [Fact]
    public async Task Scan_ObjectStreamBomb_FailsClosedWithoutInflating()
    {
        var pdf = ObjectStreamBomb.Value;

        var (result, allocated) = await Measure(() => Scanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf")));

        Assert.False(result.IsClean);
        Assert.Contains("decompress", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(allocated < AllocationCeiling, $"Allocated {allocated / (1024 * 1024)} MB while scanning a ~1 MB file.");
    }

    [Theory]
    [InlineData(1, 0)]
    [InlineData(0, 1)]
    public async Task GetPage_ContentStreamBomb_FailsClosedWithoutInflating(int page, int all)
    {
        var pdf = ContentStreamBomb.Value;

        var (result, allocated) = await Measure(() => Scanner().GetPageAsync(page, all, TestFiles.FormFile(pdf, "a.pdf")));

        Assert.False(result.IsClean);
        Assert.Null(result.Page);
        Assert.Contains("decompress", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(allocated < AllocationCeiling, $"Allocated {allocated / (1024 * 1024)} MB while extracting a ~1 MB file.");
    }

    [Fact]
    public async Task GetPage_ChainedFlateBomb_FailsClosed()
    {
        // Each layer stays small; only the second inflation explodes.
        var inner = PdfFixtures.Flate("BT ET"u8.ToArray(), 64L * 1024 * 1024);
        var pdf = PdfFixtures.WithContentStream(PdfFixtures.Flate(inner), "[/FlateDecode /FlateDecode]");
        var limits = new PdfScanLimits { MaxStreamBytes = 8 * 1024 * 1024 };

        var result = await Scanner(limits).GetPageAsync(1, 0, TestFiles.FormFile(pdf, "a.pdf"));

        Assert.False(result.IsClean);
        Assert.Null(result.Page);
    }

    [Fact]
    public async Task GetPage_RunLengthBomb_FailsClosed()
    {
        // Every 2-byte run expands to 128 bytes: 2 MB on disk is 128 MB decoded.
        var runs = new byte[2 * 1024 * 1024];
        for (int i = 0; i < runs.Length; i += 2)
        {
            runs[i] = 129;          // repeat the next byte 257 - 129 = 128 times
            runs[i + 1] = (byte)' ';
        }
        var pdf = PdfFixtures.WithContentStream([.. "BT ET "u8, .. runs, 128], "/RunLengthDecode");
        var limits = new PdfScanLimits { MaxStreamBytes = 8 * 1024 * 1024 };

        var result = await Scanner(limits).GetPageAsync(1, 0, TestFiles.FormFile(pdf, "a.pdf"));

        Assert.False(result.IsClean);
        Assert.Null(result.Page);
    }

    [Fact]
    public async Task Scan_TotalDecodedBudgetExceeded_FailsClosed()
    {
        var pdf = PdfFixtures.BuildWithObjectStream(OnePage, ["<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] >>"],
            data => PdfFixtures.Flate(data, 4096), "/FlateDecode");
        var limits = new PdfScanLimits { MaxTotalDecodedBytes = 1024 };

        var result = await Scanner(limits).ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

        Assert.False(result.IsClean);
        Assert.Contains("decompress", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Scan_ThreatInObjectStreamOverLimit_IsNotClean()
    {
        // If the parser swallowed the limit error, the object (and its /Launch action) would silently vanish.
        var pdf = PdfFixtures.BuildWithObjectStream(OnePage,
            ["<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /A << /S /Launch /F (placeholder.exe) >> >>"],
            data => PdfFixtures.Flate(data, 64 * 1024), "/FlateDecode");
        var limits = new PdfScanLimits { MaxStreamBytes = 16 * 1024 };

        var result = await Scanner(limits).ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

        Assert.False(result.IsClean);
    }

    [Fact]
    public async Task Scan_HighlyCompressedLargeStream_FailsClosed()
    {
        // 4 MB of one repeated byte compresses far beyond the 100:1 ratio limit.
        var pdf = PdfFixtures.WithContentStream(PdfFixtures.Flate("BT ET"u8.ToArray(), 4L * 1024 * 1024), "/FlateDecode");

        var result = await Scanner().GetPageAsync(1, 0, TestFiles.FormFile(pdf, "a.pdf"));

        Assert.False(result.IsClean);
        Assert.Contains("ratio", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetPage_OrdinaryCompressedPdf_IsCleanAndExtractsText()
    {
        // PdfDocumentBuilder writes Flate-compressed content streams.
        var pdf = PdfTextExtractionTests.PdfWithText("hello compressed world");

        var result = await Scanner().GetPageAsync(1, 0, TestFiles.FormFile(pdf, "a.pdf"));

        Assert.True(result.IsClean, result.Message);
        Assert.Contains("hello", result.Page);
    }

    [Fact]
    public async Task GetPage_FlateCompressedObjectStream_IsClean()
    {
        var pdf = PdfFixtures.BuildWithObjectStream(OnePage, ["<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] >>"],
            data => PdfFixtures.Flate(data), "/FlateDecode");

        var result = await Scanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

        Assert.True(result.IsClean, result.Message);
    }

    [Fact]
    public async Task GetPage_ModestTextContentStream_IsClean()
    {
        // A realistic, moderately compressible content stream must not trip the ratio check.
        var content = new StringBuilder("BT /F1 12 Tf 25 700 Td ");
        var random = new Random(43);
        while (content.Length < 2 * 1024 * 1024)
            content.Append($"({random.Next():x8} {random.Next():x8}) Tj 0 -14 Td ");
        content.Append("ET");
        var pdf = PdfFixtures.WithContentStream(PdfFixtures.Flate(Encoding.ASCII.GetBytes(content.ToString())), "/FlateDecode");

        var result = await Scanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

        Assert.True(result.IsClean, result.Message);
    }
}
