using System.Buffers;
using System.Text;
using DocuTrust.Core.Models;
using DocuTrust.Core.Scanning;
using DocuTrust.Core.Services;
using DocuTrust.Exceptions;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-062 to DT-064: small files that made PdfPig 0.1.16 overflow the stack (which ends the process), run for
/// minutes, allocate gigabytes or throw.
/// </summary>
/// <remarks>
/// A stack overflow cannot be caught. If one of these tests ever ends the whole test run with "Test host process
/// crashed", the protection it covers is gone.
/// </remarks>
public class PdfParserHazardTests
{
    private const string Pages = "<< /Type /Pages /Count 1 /Kids [3 0 R] >>";
    private const string Page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>";
    private const string CatalogWithNames = "<< /Type /Catalog /Pages 2 0 R /Names << /Dests 5 0 R >> >>";

    /// <summary>Object 5, a branch of the name tree that lists itself.</summary>
    private const string BranchOfItself = "<< /Kids [5 0 R] >>";

    private static Task<DocuTrustFileCheckResult> Scan(byte[] pdf)
        => new DocuTrustPdfScanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

    private static byte[] WithCompressedObject(string body, Func<byte[], byte[]>? encode = null, string? filter = null)
        => PdfFixtures.BuildWithObjectStream([CatalogWithNames, Pages, Page], [body], encode, filter);

    private static byte[] Replace(byte[] pdf, string oldText, string newText)
    {
        var text = Encoding.Latin1.GetString(pdf);
        Assert.Contains(oldText, text);
        return Encoding.Latin1.GetBytes(text.Replace(oldText, newText));
    }

    private static async Task AssertRefused(byte[] pdf, string reason)
    {
        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains(reason, result.Message);
    }

    // ----- DT-062: the process ends -----

    [Fact]
    public Task PageTreeThatContainsItself_IsRefused()
        => AssertRefused(PdfFixtures.Build(
        [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
            "<< /Type /Pages /Count 1 /Kids [2 0 R] >>",
        ]), "loop");

    [Fact]
    public Task PageTreeOf20000Levels_IsRefused()
        => AssertRefused(PdfFixtures.Build(
        [
            "<< /Type /Catalog /Pages 2 0 R >>",
            .. Enumerable.Range(3, 20_000).Select(next => $"<< /Type /Pages /Count 1 /Kids [{next} 0 R] >>"),
            Page,
        ]), "too deep");

    [Theory]
    [InlineData("/Kids")]
    [InlineData("/Kid#73")]
    [InlineData("/#4#Bids")] // PdfPig ignores the extra "#"
    public Task NameTreeThatContainsItself_IsRefused(string key)
        => AssertRefused(PdfFixtures.WithCatalog("/Names << /Dests 4 0 R >>", $"<< {key} [4 0 R] >>"), "loop");

    [Fact]
    public Task NameTreeThatContainsItself_InCompressedObject_IsRefused()
        => AssertRefused(WithCompressedObject(BranchOfItself, data => PdfFixtures.Flate(data), "/FlateDecode"), "loop");

    [Fact]
    public Task NameTreeThatContainsItself_InObjectStreamWithoutFilter_IsRefused()
        => AssertRefused(WithCompressedObject(BranchOfItself), "loop");

    [Fact]
    public Task ObjectThatIsAReferenceToItself_IsRefused()
        => AssertRefused(PdfFixtures.WithCatalog("/Dests << /a 4 0 R >>", "4 0 R"), "loop");

    [Theory]
    [InlineData("[1 -9 2]")]
    [InlineData("[1 2147483647 2147483647]")]
    public Task CrossReferenceStreamWithImpossibleFieldWidths_IsRefused(string widths)
        => AssertRefused(Replace(WithCompressedObject("<< >>"), "/W [1 4 2]", $"/W {widths}"), "field widths");

    [Fact]
    public Task StreamLengthsThatReferToEachOther_AreRefused()
        => AssertRefused(PdfFixtures.WithCatalog("/X 4 0 R",
            "<< /Length 5 0 R >>\nstream\nabc\nendstream",
            "<< /Length 6 0 R >>\nstream\nabc\nendstream",
            "<< /Length 4 0 R >>\nstream\nabc\nendstream"), "overly long chain");

    // ----- DT-063: time and memory -----

    [Fact]
    public Task NameTreeThatDoublesOnEveryLevel_IsRefused()
        => AssertRefused(PdfFixtures.WithCatalog("/Names << /Dests 4 0 R >>",
        [
            .. Enumerable.Range(5, 40).Select(next => $"<< /Kids [{next} 0 R {next} 0 R] >>"),
            "<< /Names [(a) [3 0 R /Fit]] >>",
        ]), "loop");

    [Theory]
    [InlineData("/W [1 4 2]", "/W [1 4 2] /Index [0 2000000000]", "declares too many objects")]
    [InlineData("/ObjStm /N 1", "/ObjStm /N 2000000000", "inspection limits")]
    public Task HugeDeclaredCount_IsRefused(string oldText, string newText, string reason)
        => AssertRefused(Replace(WithCompressedObject("<< >>"), oldText, newText), reason);

    [Fact]
    public async Task TimeLimit_InterruptsTheParser()
    {
        // PdfPig resolves every old-style destination while it opens the file, and each of these sends it on a search
        // through the whole file: far longer than the test allows, all inside one call.
        const int Streams = 8_000;
        var destinations = string.Concat(Enumerable.Range(4, Streams).Select(i => $"/n{i} {i} 0 R "));
        var stream = $"stream\n{new string('x', 900)}\nendstream";
        var pdf = PdfFixtures.WithCatalog($"/Dests << {destinations} >>",
            [.. Enumerable.Range(90_000, Streams).Select(missing => $"<< /Length {missing} 0 R >>\n{stream}")]);
        var scanner = new DocuTrustPdfScanner(ArrayPool<byte>.Shared, new PdfScanLimits { ScanTimeout = TimeSpan.FromMilliseconds(300) });

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var result = await scanner.ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

        Assert.False(result.IsScanned);
        Assert.Contains("time limit", result.Message);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"took {watch.Elapsed}");
    }

    // ----- DT-064: an exception instead of a verdict -----

    [Fact]
    public Task DeeplyNestedCompressedObject_IsAVerdictNotAnException()
        => AssertRefused(WithCompressedObject(new string('[', 300_000) + new string(']', 300_000)), "damaged");

    [Fact]
    public async Task UploadThatFailsWhileItIsParsed_IsAnErrorNotAVerdict()
    {
        var pdf = PdfFixtures.WithCatalog("");
        int opened = 0;
        var file = new StreamFormFile(() => opened++ == 0 ? new MemoryStream(pdf) : new FailingStream(pdf.Length), pdf.Length, "a.pdf");

        var scan = () => new DocuTrustPdfScanner().ScanFileContentAsync(file);

        var error = await Assert.ThrowsAsync<DocuTrustValidationException>(scan);
        Assert.IsType<IOException>(error.InnerException);
    }

    [Fact]
    public async Task StreamWithoutSeeking_IsNotReportedClean()
    {
        var pdf = PdfFixtures.WithCatalog("");
        var file = new StreamFormFile(() => new TrickleStream(pdf, seekable: false), pdf.Length, "a.pdf");

        var result = await new DocuTrustPdfScanner().ScanFileContentAsync(file);

        Assert.False(result.IsClean);
        Assert.False(result.IsScanned);
    }

    // ----- what must keep working -----

    public static TheoryData<string, byte[]> OrdinaryFiles => new()
    {
        { "the same page twice", PdfFixtures.Build(["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Count 2 /Kids [3 0 R 3 0 R] >>", Page]) },
        { "a tree of names", PdfFixtures.WithCatalog("/Names << /Dests 4 0 R >>", "<< /Kids [5 0 R 6 0 R] >>", "<< /Names [(a) [3 0 R /Fit]] >>", "<< /Names [(b) [3 0 R /Fit]] >>") },
        { "a reference to a reference", PdfFixtures.WithCatalog("/OpenAction 4 0 R", "5 0 R", "<< /S /GoTo /D [3 0 R /Fit] >>") },
        { "object stream without a filter", WithCompressedObject("<< /Names [(a) [3 0 R /Fit]] >>") },
        { "object stream with a filter", WithCompressedObject("<< /Names [(a) [3 0 R /Fit]] >>", data => PdfFixtures.Flate(data), "/FlateDecode") },
    };

    [Theory]
    [MemberData(nameof(OrdinaryFiles))]
    public async Task OrdinaryStructure_IsClean(string description, byte[] pdf)
    {
        var result = await Scan(pdf);

        Assert.True(result.IsClean, $"{description}: {result.Message}");
    }

    [Fact]
    public Task ThreatBehindAReferenceToAReference_IsStillFound()
        => AssertRefused(PdfFixtures.WithCatalog("/OpenAction 4 0 R", "5 0 R", "<< /S /URI /URI (file:///C:/placeholder.exe) >>"), "URI");

    private sealed class FailingStream(long length) : MemoryStream(new byte[length], writable: false)
    {
        public override int Read(Span<byte> buffer) => throw new IOException("The upload is gone.");

        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("The upload is gone.");

        public override int ReadByte() => throw new IOException("The upload is gone.");
    }
}
