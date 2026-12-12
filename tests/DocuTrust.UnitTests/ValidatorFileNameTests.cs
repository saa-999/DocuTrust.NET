using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

public class ValidatorFileNameTests
{
    private static Task<Core.Models.DocuTrustValidationResult> Validate(string fileName)
        => new DocuTrustFileScanner().ValidateFileAsync(TestFiles.FormFile(ValidatorTests.Pdf, fileName), ".pdf");

    // DT-045: only the last path segment was checked, so a name that walks out of the upload folder passed.
    [Theory]
    [InlineData("../../wwwroot/report.pdf")]
    [InlineData("..\\..\\inetpub\\wwwroot\\report.pdf")]
    [InlineData("/etc/cron.d/report.pdf")]
    [InlineData("\\\\attacker\\share\\report.pdf")]
    [InlineData("C:\\Users\\someone\\report.pdf")]
    [InlineData("uploads/report.pdf")]
    public async Task ClientNameWithFolderPath_IsInvalid(string fileName)
    {
        var result = await Validate(fileName);

        Assert.False(result.IsValid);
        Assert.Contains("folder path", result.Message);
    }

    [Theory]
    [InlineData("..")]
    [InlineData(".")]
    [InlineData(". .")]
    [InlineData("   ")]
    public async Task ClientNameThatIsOnlyDotsOrSpaces_IsInvalid(string fileName)
    {
        var result = await Validate(fileName);

        Assert.False(result.IsValid);
        Assert.Contains("not allowed", result.Message);
    }

    // DT-046: Windows opens a device instead of a file for these names, whatever the extension.
    [Theory]
    [InlineData("CON.pdf")]
    [InlineData("nul.pdf")]
    [InlineData("Aux.pdf")]
    [InlineData("com1.pdf")]
    [InlineData("LPT9.pdf")]
    [InlineData("COM\u00B9.pdf")]
    [InlineData("con .pdf")]
    [InlineData("nul.tar.pdf")]
    public async Task WindowsDeviceName_IsInvalid(string fileName)
    {
        var result = await Validate(fileName);

        Assert.False(result.IsValid);
        Assert.Contains("not allowed", result.Message);
    }

    // DT-047: Apache runs a handler for any extension in the name, so shell.php.pdf is executed as PHP on a
    // server set up with "AddHandler application/x-httpd-php .php".
    [Theory]
    [InlineData("shell.php.pdf")]
    [InlineData("shell.PHTML.pdf")]
    [InlineData("shell.php5.pdf")]
    [InlineData("shell.phar.pdf")]
    [InlineData("shell.aspx.pdf")]
    [InlineData("shell.jsp.pdf")]
    [InlineData("shell.cgi.pdf")]
    [InlineData("shell.shtml.pdf")]
    [InlineData("a.php.b.pdf")]
    public async Task HiddenServerScriptExtension_IsInvalid(string fileName)
    {
        var result = await Validate(fileName);

        Assert.False(result.IsValid);
        Assert.Contains("script extension", result.Message);
    }

    [Theory]
    [InlineData("report.pdf")]
    [InlineData("invoice.exe.pdf")]
    [InlineData("v1.2.final.pdf")]
    [InlineData("photos.php-notes.pdf")]
    [InlineData("console.pdf")]
    [InlineData("com10.pdf")]
    [InlineData("null.pdf")]
    [InlineData("annual report 2026.pdf")]
    [InlineData("تقرير.pdf")]
    [InlineData(".hidden.pdf")]
    [InlineData("blob")]
    public async Task PlainClientName_IsValid(string fileName)
    {
        var result = await Validate(fileName);

        Assert.True(result.IsValid, result.Message);
    }
}
