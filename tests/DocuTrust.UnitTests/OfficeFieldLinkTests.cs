using System.Security;
using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-056: Word field codes that fetch a file. Only DDE fields were looked at, so the targets refused in
/// relationships were accepted in fields. Backslashes are doubled inside field codes. Hosts are placeholders.
/// </summary>
public class OfficeFieldLinkTests
{
    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(string instruction)
    {
        var body = $"<w:p><w:fldSimple w:instr=\"{SecurityElement.Escape(instruction)}\"/></w:p>";
        return new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(OoxmlBuilder.Word(body).Build(), "a.docx"));
    }

    [Theory]
    [InlineData(@" INCLUDEPICTURE ""\\\\placeholder-host\\share\\x.png"" \d ")]
    [InlineData(@"INCLUDEPICTURE \\\\placeholder-host\\share\\x.png")]
    [InlineData(@"INCLUDEPICTURE \d ""\\\\placeholder-host\\share\\x.png""")]
    [InlineData(@"INCLUDEPICTURE \x ""\\\\placeholder-host\\x.png""")] // \x takes a value in INCLUDETEXT, not here
    [InlineData(@"INCLUDEPICTURE """" ""\\\\placeholder-host\\x.png""")]
    [InlineData(@"INCLUDEPICTURE \c ""\\\\placeholder-host\\x.flt"" ""x.png""")]
    [InlineData(@"INCLUDETEXT ""x.xml"" \t ""https://placeholder.example/x.xsl""")]
    [InlineData(@"IncludePicture ""//placeholder-host/share/x.png""")]
    [InlineData(@"IMPORT ""file://placeholder-host/x.png""")]
    [InlineData("INCLUDEPICTURE \u201C\\\\\\\\placeholder-host\\\\x.png\u201D")] // curly quotes work too
    [InlineData(@"INCLUDETEXT ""https://placeholder.example/x.docx""")]
    [InlineData(@"INCLUDE ""\\\\placeholder-host\\x.docx""")]
    [InlineData(@"LINK Word.Document.8 ""http://placeholder.example/x.doc"" """" \a \r")]
    [InlineData(@"LINK Excel.Sheet.8 ""\\\\placeholder-host\\x.xls"" ""Sheet1!R1C1"" \a")]
    [InlineData(@"RD ""\\\\placeholder-host\\x.doc""")]
    [InlineData(@"HYPERLINK ""\\\\placeholder-host\\x""")]
    [InlineData(@"HYPERLINK ""javascript:x""")]
    [InlineData(@"HYPERLINK ""ms-msdt:/id x""")]
    public async Task FieldWithADangerousTarget_IsDetected(string instruction)
    {
        var result = await Scan(instruction);

        Assert.False(result.IsClean);
        Assert.Contains("Field code", result.Message);
    }

    [Fact]
    public async Task DatabaseField_IsDetected()
    {
        var result = await Scan(@"DATABASE \d ""C:\\x.mdb"" \c ""DBQ=x"" \s ""SELECT 1""");

        Assert.False(result.IsClean);
        Assert.Contains("DATABASE", result.Message);
    }

    [Fact]
    public async Task TargetComputedByANestedField_IsDetected()
    {
        const string body = "<w:p><w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:instrText>INCLUDETEXT \"</w:instrText></w:r>"
            + "<w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:instrText>QUOTE 92 92</w:instrText></w:r><w:r><w:fldChar w:fldCharType=\"end\"/></w:r>"
            + "<w:r><w:instrText>placeholder-host\"</w:instrText></w:r><w:r><w:fldChar w:fldCharType=\"end\"/></w:r></w:p>";

        var result = await new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(OoxmlBuilder.Word(body).Build(), "a.docx"));

        Assert.False(result.IsClean);
    }

    [Theory]
    [InlineData(@"INCLUDEPICTURE ""https://example.com/logo.png"" \* MERGEFORMATINET")]
    [InlineData(@"INCLUDEPICTURE ""cid:image001.png@01D00000.00000000"" \* MERGEFORMATINET")]
    [InlineData(@"INCLUDEPICTURE ""C:\\Users\\someone\\logo.png"" \d")]
    [InlineData(@"HYPERLINK \l ""_Toc123"" \o ""C:\\ not a target""")]
    [InlineData(@"HYPERLINK ""https://example.com/a?b=c:d""")]
    [InlineData(@"HYPERLINK ""mailto:someone@example.com""")]
    [InlineData(@"LINK Excel.Sheet.12 ""C:\\Reports\\a.xlsx"" ""Sheet1!R1C1:R2C2"" \a \f 0 \p")]
    [InlineData(@"INCLUDETEXT ""chapter1.docx""")]
    [InlineData(@"INCLUDETEXT ""x.xml"" \n ""xmlns:a='urn:x'"" \x ""a:b/c""")]
    [InlineData(@"TOC \o ""1-3"" \h \z \u")]
    [InlineData(@"PAGE \* MERGEFORMAT")]
    [InlineData(@"IF 1 = 1 ""\\\\ text"" ""other""")]
    [InlineData("HYPERLINK")]
    [InlineData(@"INCLUDEPICTURE \")]
    [InlineData("HYPERLINK \"unterminated")]
    public async Task OrdinaryField_IsClean(string instruction)
    {
        var result = await Scan(instruction);

        Assert.True(result.IsClean, result.Message);
    }
}
