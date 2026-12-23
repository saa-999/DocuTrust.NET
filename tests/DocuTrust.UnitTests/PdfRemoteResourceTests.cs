using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-051: ways to make a PDF reader open something outside the document that are not a /Launch or a direct link.
/// Hosts are placeholders.
/// </summary>
public class PdfRemoteResourceTests
{
    private const string RelativeLink = "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI (setup.exe) >> >>";

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(byte[] pdf)
        => new DocuTrustPdfScanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

    private static byte[] WithBase(string baseUri) => PdfFixtures.Build(
    [
        $"<< /Type /Catalog /Pages 2 0 R /URI << /Base ({baseUri}) >> >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R] >>",
        RelativeLink,
    ]);

    [Theory]
    [InlineData("file://placeholder-host/share/")]
    [InlineData("\\\\\\\\placeholder-host\\\\share\\\\")]
    public async Task DocumentBaseThatTurnsRelativeLinksIntoFiles_IsDetected(string baseUri)
    {
        var result = await Scan(WithBase(baseUri));

        Assert.False(result.IsClean);
        Assert.Contains("base", result.Message);
    }

    [Fact]
    public async Task ThreadActionInAnotherFile_IsDetected()
    {
        var result = await Scan(PdfFixtures.WithCatalog("/OpenAction 4 0 R", "<< /S /Thread /F (other.pdf) /D 0 >>"));

        Assert.False(result.IsClean);
        Assert.Contains("/Thread", result.Message);
    }

    [Theory]
    [InlineData("/F")]
    [InlineData("/UF")]
    public async Task FileSpecificationOnANetworkShare_IsDetected(string key)
    {
        var pdf = PdfFixtures.WithCatalog("/PieceInfo 4 0 R", $"<< /Type /Filespec {key} (\\\\\\\\placeholder-host\\\\share\\\\x) >>");

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("network", result.Message);
    }

    [Theory]
    [InlineData("/F (\\\\\\\\placeholder-host\\\\share\\\\x)")]
    [InlineData("/F << /Type /Filespec /F (x.bin) >>")]
    [InlineData("/F 9 0 R")]
    [InlineData("/#46 (x.bin)")]
    public async Task StreamWhoseDataIsInAnExternalFile_IsDetected(string entry)
    {
        var pdf = PdfFixtures.WithPage("/Contents 4 0 R", $"<< /Length 0 {entry} >>\nstream\n\nendstream");

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("external file", result.Message);
    }

    [Fact]
    public async Task OrdinaryUsesOfTheSameKeys_AreClean()
    {
        var pdf = PdfFixtures.Build(
        [
            "<< /Type /Catalog /Pages 2 0 R /URI << /Base (https://example.com/docs/) >> /OpenAction << /S /Thread /D 0 >> >>",
            "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R] /Contents 5 0 R >>",
            "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /F 4 /A << /S /URI /URI (page.html) >> >>",
            "<< /Length 2 /DecodeParms << /F 1 >> /Name /F >>\nstream\nBT\nendstream",
        ]);

        var result = await Scan(pdf);

        Assert.True(result.IsClean, result.Message);
    }
}
