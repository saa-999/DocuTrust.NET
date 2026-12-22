using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-048: any value in a PDF may be written as a reference to another object. The rules only looked at values
/// written in place, so moving one name or string into its own object hid the action. Payloads are benign.
/// </summary>
public class PdfIndirectValueTests
{
    private static readonly string[] OnePage =
    [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [5 0 R] >>",
    ];

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(byte[] pdf)
        => new DocuTrustPdfScanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

    private static byte[] LinkTo(string uriValue, params string[] extraObjects)
        => PdfFixtures.WithPage("/Annots [4 0 R]",
            [$"<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI {uriValue} >> >>", .. extraObjects]);

    [Theory]
    [InlineData("(file:///C:/placeholder.exe)")]
    [InlineData("(javascript:app.alert\\(1\\))")]
    [InlineData("<66696C653A2F2F2F78>")] // "file:///x" as a hex string
    [InlineData("6 0 R")]                // a reference to a reference
    public async Task UriStoredInItsOwnObject_IsStillChecked(string uriObject)
    {
        var result = await Scan(LinkTo("5 0 R", uriObject, "(file:///C:/placeholder.exe)"));

        Assert.False(result.IsClean);
        Assert.Contains("URI", result.Message);
    }

    [Fact]
    public async Task UriThatIsNotText_FailsClosed()
    {
        var result = await Scan(LinkTo("5 0 R", "<< /Length 9 >>\nstream\nfile:///x\nendstream"));

        Assert.False(result.IsClean);
    }

    [Fact]
    public async Task ActionTypeStoredInItsOwnObject_IsStillChecked()
    {
        var pdf = PdfFixtures.BuildWithObjectStream(OnePage,
        [
            "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S 6 0 R /F (placeholder.exe) >> >>",
            "/Launch",
        ]);

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("/Launch", result.Message);
    }

    [Fact]
    public async Task AnnotationSubtypeStoredInItsOwnObject_IsStillChecked()
    {
        var pdf = PdfFixtures.BuildWithObjectStream(OnePage,
        [
            "<< /Type /Annot /Subtype 6 0 R /Rect [0 0 10 10] >>",
            "/FileAttachment",
        ]);

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("attachment", result.Message);
    }

    [Fact]
    public async Task ReferencesThatFormALoop_FailClosed()
    {
        var result = await Scan(LinkTo("5 0 R", "6 0 R", "5 0 R"));

        Assert.False(result.IsClean);
    }

    [Theory]
    [InlineData("(https://example.com/page)")]
    [InlineData("(tel:+966500000000)")]
    [InlineData("null")]
    public async Task HarmlessUriStoredInItsOwnObject_IsClean(string uriObject)
    {
        var result = await Scan(LinkTo("5 0 R", uriObject));

        Assert.True(result.IsClean, result.Message);
    }
}
