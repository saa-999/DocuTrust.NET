using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-066: an object that holds several values. PdfPig uses the last one and other readers use the first, so a link to
/// a file could stand in front of a harmless one that was checked instead. Targets are placeholders.
/// </summary>
public class PdfAmbiguousObjectTests
{
    private const string Link = "<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A 5 0 R >>";
    private const string FileAction = "<< /S /URI /URI (file:///C:/placeholder.exe) >>";
    private const string WebAction = "<< /S /URI /URI (https://example.com) >>";

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(string action)
        => new DocuTrustPdfScanner().ScanFileContentAsync(TestFiles.FormFile(
            PdfFixtures.WithPage("/Annots [4 0 R]", Link, action, "(https://example.com)"), "a.pdf"));

    [Theory]
    [InlineData(FileAction + " " + WebAction)]
    [InlineData(FileAction + " 1")]
    [InlineData(FileAction + " word")]
    [InlineData(FileAction + " aWordLongerThanEveryKeyword")]
    [InlineData(FileAction + " /Name")]
    [InlineData(FileAction + " [ ]")]
    [InlineData(FileAction + " (text)")]
    [InlineData(FileAction + " <00>")]
    [InlineData(FileAction + " 6 0 R")]
    [InlineData(FileAction + " % comment\n" + WebAction)]
    [InlineData(FileAction + "\n7 0 obj\n" + WebAction + " " + WebAction)] // the first object has no "endobj"
    [InlineData("<< /X [ >> " + WebAction)]                                 // an array that hides what follows it
    [InlineData("[ " + WebAction)]
    [InlineData("<< /Length 1 >> " + WebAction + "\nstream\nx\nendstream")]
    public async Task ObjectWithSeveralValues_IsRefused(string action)
    {
        var result = await Scan(action);

        Assert.False(result.IsClean);
        Assert.Contains("different ways", result.Message);
    }

    [Fact]
    public async Task ObjectThatHoldsAWord_IsRefused()
    {
        var result = await Scan("word");

        Assert.False(result.IsClean);
    }

    [Theory]
    [InlineData(WebAction)]
    [InlineData("<< /S /URI /URI 6 0 R >>")]
    [InlineData("<< /S /URI /URI (https://example.com) /X [1 [2 << /Y [3] >>] /Z] >>")]
    [InlineData("% comment\n" + WebAction + " % another one")]
    [InlineData(WebAction + "endobj 7 0 obj 6 0 R endobj 8 0 obj [6 0 R 1 2] endobj 9 0 obj null endobj 10 0 obj -1.5")]
    [InlineData(WebAction + "endobj 7 0 obj endobj 8 0 obj true")] // an empty object
    [InlineData(WebAction + "\n7 0 obj\n" + WebAction)]             // the first object has no "endobj"
    [InlineData(WebAction + " >>")]
    [InlineData("<< /S /URI /URI (a\\)b endobj (c) 1 2) >>")]
    public async Task ObjectWithOneValue_IsClean(string action)
    {
        var result = await Scan(action);

        Assert.True(result.IsClean, result.Message);
    }
}
