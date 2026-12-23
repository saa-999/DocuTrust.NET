using System.IO.Compression;
using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-053: a package that two readers can understand differently. Checks ran on one reading; Office could use the other.
/// </summary>
public class OfficePackageStructureTests
{
    private const string TemplateRel = OoxmlBuilder.RelNs + "/attachedTemplate";

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(byte[] package)
        => new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(package, "a.docx"));

    private static byte[] WithExtraEntry(byte[] package, string name, string content)
    {
        using var stream = new MemoryStream();
        stream.Write(package);
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Update, leaveOpen: true))
        {
            using var writer = new StreamWriter(zip.CreateEntry(name).Open());
            writer.Write(content);
        }
        return stream.ToArray();
    }

    [Theory]
    [InlineData("[Content_Types].xml")]
    [InlineData("[content_types].XML")]
    [InlineData("word/document.xml")]
    [InlineData("word\\document.xml")]
    [InlineData("word/%64ocument.xml")]
    public async Task TwoPartsWithTheSameName_AreRefused(string secondName)
    {
        var result = await Scan(WithExtraEntry(OoxmlBuilder.Word().Build(), secondName, "<x/>"));

        Assert.False(result.IsClean);
        Assert.Contains("same name", result.Message);
    }

    [Theory]
    [InlineData("[Content_Types].xml/[0].piece")]
    [InlineData("word/document.xml/[1].last.piece")]
    public async Task PartSplitIntoPieces_IsRefused(string name)
    {
        var result = await Scan(WithExtraEntry(OoxmlBuilder.Word().Build(), name, "<x/>"));

        Assert.False(result.IsClean);
        Assert.Contains("pieces", result.Message);
    }

    [Theory]
    [InlineData("word/_rels/document.xml.re%6Cs", " Type=\"TYPE\" TargetMode=\"External\"")]
    [InlineData("word/_rels/document.xml.rels", " Type=\" TYPE \" TargetMode=\"External\"")]
    [InlineData("word/_rels/document.xml.rels", " Type=\"TYPE\" TargetMode=\" External \"")]
    public async Task RemoteTemplateWrittenUnusually_IsDetected(string partName, string attributes)
    {
        var relationship = $"<Relationship Id=\"r1\" Target=\"https://placeholder.example/x.dotx\"{attributes.Replace("TYPE", TemplateRel)}/>";
        var xml = $"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{relationship}</Relationships>";

        var result = await Scan(WithExtraEntry(OoxmlBuilder.Word().Build(), partName, xml));

        Assert.False(result.IsClean);
        Assert.Contains("template", result.Message);
    }

    [Fact]
    public async Task FolderEntriesAndOfficeTrash_AreClean()
    {
        var package = WithExtraEntry(WithExtraEntry(OoxmlBuilder.Word().Build(), "word/", ""), "[trash]/0000.dat", "\0\0\0\0");

        var result = await Scan(package);

        Assert.True(result.IsClean, result.Message);
    }
}
