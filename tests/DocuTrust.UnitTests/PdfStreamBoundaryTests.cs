using System.IO.Compression;
using System.Text;
using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-050: the raw scan skips stream bodies. A "stream" that only looks like the keyword (in a comment or a string)
/// made it skip real objects, which hid scripts and appended archives.
/// </summary>
public class PdfStreamBoundaryTests
{
    private const string Script = "99 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n";

    private static readonly string[] OnePage =
    [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ];

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(byte[] pdf)
        => new DocuTrustPdfScanner().ScanFileContentAsync(TestFiles.FormFile(pdf, "a.pdf"));

    private static string Zip()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var entry = zip.CreateEntry("readme.txt", CompressionLevel.NoCompression).Open();
            entry.Write("benign text"u8);
        }
        return Encoding.Latin1.GetString(ms.ToArray());
    }

    [Theory]
    [InlineData("%stream\n")]
    [InlineData("% >>stream\n")]
    [InlineData("98 0 obj\n<< /Title (>>stream\n) >>\nendobj\n")]
    [InlineData("98 0 obj\n<< /Title (\\)>>stream\n) >>\nendobj\n")]
    [InlineData("98 0 obj\n<< /Title (a(b)>>stream\n) >>\nendobj\n")]
    [InlineData("98 0 obj\n<< /Length 0 >>\nstream\nno end marker\nendobj\n")]
    public async Task ScriptAfterTextThatLooksLikeAStream_IsDetected(string decoy)
    {
        var result = await Scan(PdfFixtures.Build(OnePage, appendAfterEof: decoy + Script));

        Assert.False(result.IsClean);
        Assert.Contains("JavaScript", result.Message);
    }

    [Fact]
    public async Task ScriptBesideAFakeStreamInTheSameObject_IsDetected()
    {
        var pdf = PdfFixtures.Build(OnePage, appendAfterEof: "99 0 obj\n<< /X (>>stream\n) /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n");

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
    }

    [Fact]
    public async Task ZipAppendedAfterAFakeStream_IsDetected()
    {
        var result = await Scan(PdfFixtures.Build(OnePage, appendAfterEof: "%stream\n" + Zip()));

        Assert.False(result.IsClean);
        Assert.Contains("polyglot", result.Message);
    }

    // ZIP readers look for the directory at the end of the file and do not care that it sits in a PDF stream.
    [Fact]
    public async Task CompleteZipInsideTheLastStream_IsDetected()
    {
        var zip = Zip();
        var pdf = PdfFixtures.Build([.. OnePage, $"<< /Length {zip.Length} >>\nstream\n{zip}\nendstream"]);

        var result = await Scan(pdf);

        Assert.False(result.IsClean);
        Assert.Contains("polyglot", result.Message);
    }

    [Theory]
    [InlineData("<< /Length 40 >>\nstream\n")]
    [InlineData("<< /Length 40 >> stream\r\n")]
    [InlineData("<< /Length 40 >>\n% a comment (with a parenthesis\nstream\n")]
    [InlineData("<< /Length 40 /Note (50% \\( of ) >>\nstream\n")]
    [InlineData("<< /Length 40 /Id <AB12> >>stream\n")]
    public async Task NamesInsideARealStreamBody_AreIgnored(string beforeBody)
    {
        var body = "/JS /Launch /JavaScript <41> ( [ endstr ";
        var pdf = PdfFixtures.Build([.. OnePage, $"{beforeBody}{body}\nendstream"]);

        var result = await Scan(pdf);

        Assert.True(result.IsClean, result.Message);
    }
}
