using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-052: names inside compressed object streams were only seen by the walk from the catalog, which leaves out the
/// structure tree and anything not linked. They now get the same name scan as the rest of the file.
/// </summary>
public class PdfObjectStreamNameTests
{
    private static readonly string[] TaggedPage =
    [
        "<< /Type /Catalog /Pages 2 0 R /StructTreeRoot 5 0 R >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(byte[] pdf)
        => new DocuTrustPdfScanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

    [Fact]
    public async Task AttachmentInTheStructureTree_IsDetected()
    {
        var pdf = PdfFixtures.BuildWithObjectStream(TaggedPage,
        [
            "<< /Type /StructTreeRoot /K 6 0 R >>",
            "<< /Type /StructElem /S /Document /AF [7 0 R] >>",
            "<< /Type /Filespec /F (placeholder.exe) /EF << /F 4 0 R >> >>",
        ]);

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("/EF", result.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ScriptInACompressedObjectNothingLinksTo_IsDetected(bool deflated)
    {
        var pdf = PdfFixtures.BuildWithObjectStream(TaggedPage,
            ["<< /Type /StructTreeRoot >>", "<< /S /JavaScript /JS (app.alert\\(1\\)) >>"],
            deflated ? data => PdfFixtures.Flate(data) : null,
            deflated ? "/FlateDecode" : null);

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("compressed object", result.Message);
    }

    [Fact]
    public async Task OrdinaryTaggedDocument_IsClean()
    {
        var pdf = PdfFixtures.BuildWithObjectStream(TaggedPage,
        [
            "<< /Type /StructTreeRoot /K 6 0 R /RoleMap << /Heading /H1 >> >>",
            "<< /Type /StructElem /S /P /T (stream of consciousness) /P 5 0 R >>",
        ]);

        var result = await Scan(pdf);

        Assert.True(result.IsClean, result.Message);
    }
}
