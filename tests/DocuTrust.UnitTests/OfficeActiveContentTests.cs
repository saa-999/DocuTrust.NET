using System.IO.Compression;
using System.Text;
using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// Active content that needs no macro part: imported files (DT-054), ActiveX controls, ribbon callbacks and data
/// connections that refresh by themselves (DT-055). Payloads are benign markers; hosts are placeholders.
/// </summary>
public class OfficeActiveContentTests
{
    private const string Rel = OoxmlBuilder.RelNs;
    private const string AltChunkRel = Rel + "/aFChunk";
    private const string RibbonRel = "http://schemas.microsoft.com/office/2006/relationships/ui/extensibility";
    private const string RibbonNs = "http://schemas.microsoft.com/office/2006/01/customui";

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(OoxmlBuilder builder)
        => new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(builder.Build(), "a.docx"));

    private static OoxmlBuilder WordImporting(string target, bool external = false)
        => OoxmlBuilder.Word("<w:p/><w:altChunk r:id=\"rIdC\"/>").Rel("word/document.xml", "rIdC", AltChunkRel, target, external);

    private static OoxmlBuilder ExcelWith(string part, string xml, string relationship)
        => OoxmlBuilder.Excel()
            .Part($"xl/{part}", xml, "application/vnd.openxmlformats-officedocument.spreadsheetml.x+xml")
            .Rel("xl/workbook.xml", "rIdX", Rel + relationship, part);

    [Theory]
    [InlineData("chunk.htm", "<html><body>x</body></html>")]
    [InlineData("chunk.mht", "MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\nx")]
    [InlineData("chunk.txt", "plain words")]
    public async Task ImportedContentThatIsNotAnOfficeFile_IsDetected(string name, string content)
    {
        var result = await Scan(WordImporting(name).Default(Path.GetExtension(name)[1..], "text/html").Part("word/" + name, content));

        Assert.False(result.IsClean);
        Assert.Contains("altChunk", result.Message);
    }

    [Theory]
    [InlineData("/word/chunk.htm")]
    [InlineData("../word/./chunk.htm")]
    [InlineData("chunk%2Ehtm")]
    [InlineData("missing.docx")]
    public async Task ImportedContent_IsFoundHoweverTheTargetIsWritten(string target)
    {
        var builder = WordImporting(target).Default("htm", "text/html")
            .Part("word/chunk.htm", "<html/>")
            .Part("chunk.htm", OoxmlBuilder.Word().Build()); // a harmless file where a careless resolver would look

        var result = await Scan(builder);

        Assert.False(result.IsClean);
    }

    [Fact]
    public async Task ImportedContentFromTheWeb_IsDetected()
    {
        var result = await Scan(WordImporting("https://placeholder.example/x.docx", external: true));

        Assert.False(result.IsClean);
        Assert.Contains("altChunk", result.Message);
    }

    [Fact]
    public async Task ImportedCleanWordFile_IsClean()
    {
        var result = await Scan(WordImporting("part.docx").Default("docx", "application/octet-stream")
            .Part("word/part.docx", OoxmlBuilder.Word().Build()));

        Assert.True(result.IsClean, result.Message);
    }

    [Fact]
    public async Task RtfInsideAPackage_IsDetected()
    {
        var result = await Scan(OoxmlBuilder.Word().Default("bin", "application/octet-stream").Part("word/data.bin", @"{\rtf1 benign}"));

        Assert.False(result.IsClean);
        Assert.Contains("RTF", result.Message);
    }

    [Fact]
    public async Task ActiveXRelationship_IsDetected()
    {
        var result = await Scan(OoxmlBuilder.Word()
            .Part("word/activeX/activeX1.xml", "<ocx/>", "application/xml")
            .Rel("word/document.xml", "rIdA", Rel + "/control", "activeX/activeX1.xml"));

        Assert.False(result.IsClean);
        Assert.Contains("ActiveX", result.Message);
    }

    [Theory]
    [InlineData("application/vnd.ms-office.activeX+xml")]
    [InlineData("application/vnd.ms-office.activeX")]
    public async Task ActiveXContentType_IsDetected(string contentType)
    {
        var result = await Scan(OoxmlBuilder.Word().Part("word/x1.xml", "<ocx/>", contentType));

        Assert.False(result.IsClean);
        Assert.Contains("ActiveX", result.Message);
    }

    [Theory]
    [InlineData("<customUI xmlns=\"NS\" onLoad=\"\\\\placeholder-host\\x.dotm!Run\"/>")]
    [InlineData("<customUI xmlns=\"NS\"><ribbon><tabs><tab id=\"t\"><group id=\"g\"><button id=\"b\" onAction=\"Run\"/></group></tab></tabs></ribbon></customUI>")]
    [InlineData("<c:customUI xmlns:c=\"NS\"><c:ribbon><c:tabs><c:tab id=\"t\" getVisible=\"Run\"/></c:tabs></c:ribbon></c:customUI>")]
    [InlineData("<customUI xmlns=\"NS\" loadImage=\"Run\"/>")]
    public async Task RibbonThatCallsMacros_IsDetected(string xml)
    {
        var result = await Scan(OoxmlBuilder.Word().Part("customUI/customUI.xml", xml.Replace("NS", RibbonNs)).Rel("", "rIdU", RibbonRel, "customUI/customUI.xml"));

        Assert.False(result.IsClean);
        Assert.Contains("ribbon", result.Message);
    }

    [Fact]
    public async Task RibbonThatOnlyRearrangesBuiltInCommands_IsClean()
    {
        var xml = $"<customUI xmlns=\"{RibbonNs}\"><ribbon startFromScratch=\"false\"><tabs><tab idMso=\"TabHome\" visible=\"true\"/></tabs></ribbon></customUI>";

        var result = await Scan(OoxmlBuilder.Word().Part("customUI/customUI.xml", xml).Rel("", "rIdU", RibbonRel, "customUI/customUI.xml"));

        Assert.True(result.IsClean, result.Message);
    }

    [Theory]
    [InlineData("connections.xml", "/connections", "<connections xmlns=\"NS\"><connection id=\"1\" type=\"4\" refreshOnLoad=\"1\"><webPr url=\"https://placeholder.example/\"/></connection></connections>")]
    [InlineData("connections.xml", "/connections", "<connections xmlns=\"NS\"><connection id=\"1\" type=\"1\" refreshOnLoad=\"true\"/></connections>")]
    [InlineData("connections.xml", "/connections", "<connections xmlns=\"NS\"><connection id=\"1\" type=\"1\" interval=\"1\"/></connections>")]
    [InlineData("connections.xml", "/connections", "<connections xmlns=\"NS\"><connection id=\"1\" type=\"4\"><webPr url=\"file://placeholder-host/x\"/></connection></connections>")]
    [InlineData("queryTable1.xml", "/queryTable", "<queryTable xmlns=\"NS\" name=\"q\" connectionId=\"1\" refreshOnLoad=\"1\"/>")]
    public async Task ConnectionThatFetchesByItself_IsDetected(string part, string relationship, string xml)
    {
        var result = await Scan(ExcelWith(part, xml.Replace("NS", OoxmlBuilder.SheetNs), relationship));

        Assert.False(result.IsClean);
        Assert.Contains("connection", result.Message);
    }

    [Theory]
    [InlineData("connections.xml", "/connections", "<connections xmlns=\"NS\"><connection id=\"1\" type=\"1\" refreshOnLoad=\"0\" interval=\"0\"/></connections>")]
    [InlineData("pivotCacheDefinition1.xml", "/pivotCacheDefinition", "<pivotCacheDefinition xmlns=\"NS\" refreshOnLoad=\"1\"><cacheSource type=\"worksheet\"/></pivotCacheDefinition>")]
    public async Task DataThatWaitsForTheUserOrStaysInTheFile_IsClean(string part, string relationship, string xml)
    {
        var result = await Scan(ExcelWith(part, xml.Replace("NS", OoxmlBuilder.SheetNs), relationship));

        Assert.True(result.IsClean, result.Message);
    }
}
