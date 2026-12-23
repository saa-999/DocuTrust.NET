using DocuTrust.Core.Models;
using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-057: an OLE object embedded in a document is judged by its structure: its class, whether it is a link, and the
/// files inside it. Searching its bytes for four names missed links, abused classes and everything compressed.
/// </summary>
public class OleObjectStructureTests
{
    private const string UrlMoniker = "79EAC9E0-BAF9-11CE-8C82-00AA004BA90B";
    private const string ScriptMoniker = "06290BD3-48AA-11D2-8432-006008C3FBFC";
    private const string Equation3 = "0002CE02-0000-0000-C000-000000000046";
    private const string ShellExplorer = "EAB22AC3-30C1-11CF-A7EB-0000C05BAE0B";
    private const string WordDocument = "00020906-0000-0000-C000-000000000046";

    private static Task<DocuTrustFileCheckResult> ScanEmbedded(CfbBuilder ole) => ScanEmbedded(ole.Build());

    private static async Task<DocuTrustFileCheckResult> ScanEmbedded(byte[] ole)
    {
        var package = OoxmlBuilder.Word().Part("word/embeddings/oleObject1.bin", ole).Build();
        return await new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(package, "a.docx"));
    }

    /// <summary>An "\1Ole" stream: version, flags (bit 0 = linked), then where a moniker would be.</summary>
    private static CfbBuilder OleObject(byte flags, string? monikerClass = null)
        => new CfbBuilder().Stream("\u0001Ole",
            [1, 0, 0, 2, flags, 0, 0, 0, .. new byte[12], .. monikerClass == null ? [] : new Guid(monikerClass).ToByteArray()]);

    [Fact]
    public async Task ModernScan_LinkedOleObject_IsRefused()
    {
        var result = await ScanEmbedded(OleObject(flags: 1));

        Assert.False(result.IsClean);
        Assert.Contains("Linked OLE object", result.Message);
    }

    [Theory]
    [InlineData(UrlMoniker)]
    [InlineData(ScriptMoniker)]
    public async Task ModernScan_MonikerInObjectNotMarkedAsLink_IsRefused(string monikerClass)
    {
        var result = await ScanEmbedded(OleObject(flags: 0, monikerClass));

        Assert.False(result.IsClean);
    }

    [Theory]
    [InlineData(Equation3)]
    [InlineData(ShellExplorer)]
    public async Task ModernScan_ObjectOfAnAbusedClass_IsRefused(string classId)
    {
        var result = await ScanEmbedded(new CfbBuilder().Storage("Object", new Guid(classId)).Stream("CONTENTS", new byte[100]));

        Assert.False(result.IsClean);
    }

    [Fact]
    public async Task ModernScan_OrdinaryEmbeddedObject_IsClean()
    {
        var ole = OleObject(flags: 0).Storage("Object", new Guid(WordDocument)).Stream("CONTENTS", new byte[5000]);

        var result = await ScanEmbedded(ole);

        Assert.True(result.IsClean, result.Message);
    }

    [Fact]
    public async Task ModernScan_MacroPackageInsideAnOleObject_IsRefused()
    {
        var macroDocument = OoxmlBuilder.Word(macroEnabled: true).Build();

        var result = await ScanEmbedded(new CfbBuilder().Stream("Package", macroDocument));

        Assert.False(result.IsClean);
        Assert.Contains("macro", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ModernScan_CleanPackageInsideAnOleObject_IsClean()
    {
        var result = await ScanEmbedded(new CfbBuilder().Stream("Package", OoxmlBuilder.Word().Build()));

        Assert.True(result.IsClean, result.Message);
    }

    [Fact]
    public async Task ModernScan_RtfInsideAnOleObject_IsRefused()
    {
        var result = await ScanEmbedded(new CfbBuilder().Stream("CONTENTS", TestFiles.Ascii("{\\rtf1 hello}")));

        Assert.False(result.IsClean);
        Assert.Contains("RTF", result.Message);
    }

    [Fact]
    public async Task ModernScan_OleObjectThatCannotBeRead_IsRefused()
    {
        var result = await ScanEmbedded(TestFiles.Cfb(4096));

        Assert.False(result.IsClean);
        Assert.Contains("cannot be read", result.Message);
    }

    [Fact]
    public async Task ModernScan_OleObjectsNestedTooDeeply_IsRefused()
    {
        var nested = Enumerable.Range(0, 5).Aggregate(CfbBuilder.Word().Build(), (inner, _) => new CfbBuilder().Stream("CONTENTS", inner).Build());

        var result = await ScanEmbedded(nested);

        Assert.False(result.IsClean);
        Assert.Contains("nested too deeply", result.Message);
    }

    [Fact]
    public async Task LegacyScan_MacroPackageInsideALegacyDocument_IsRefused()
    {
        var content = CfbBuilder.Word().Stream("Package", OoxmlBuilder.Word(macroEnabled: true).Build()).Build();

        var result = await new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(content, "a.doc"));

        Assert.False(result.IsClean);
        Assert.Contains("Embedded package", result.Message);
    }

    [Fact]
    public async Task LegacyScan_CompressionBombInsideALegacyDocument_IsRefused()
    {
        var limits = new DocuTrust.Core.Scanning.OfficeScanLimits { MaxTotalUncompressedBytes = 1024 * 1024, CompressionRatioThresholdBytes = 64 * 1024 };
        var bomb = OoxmlBuilder.Word().Part("word/media/image1.emf", new byte[2 * 1024 * 1024]).Build();
        var content = CfbBuilder.Word().Stream("Package", bomb).Build();

        var result = await new DocuTrustOfficeScanner(System.Buffers.ArrayPool<byte>.Shared, limits).ScanFileContentAsync(TestFiles.FormFile(content, "a.doc"));

        Assert.False(result.IsClean);
        Assert.Contains("zip bomb", result.Message);
    }
}
