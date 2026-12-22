using DocuTrust.Core.Scanning;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>DT-049: one rule for link targets, whatever format they come from. Hosts are placeholders.</summary>
public class LinkRulesTests
{
    [Theory]
    [InlineData(@"\\host\share")]
    [InlineData("//host/share")]
    [InlineData(@"/\host/share")]
    [InlineData(@"\/host/share")]
    [InlineData(@"  \\host\share")]
    [InlineData("\t//host/share")]
    [InlineData("/\n/host/share")]
    [InlineData("\u200B//host/share")]
    [InlineData("%5C%5Chost%5Cshare")]
    [InlineData("%2F/host/share")]
    public void NetworkPath_InAnySpelling_IsRefused(string target)
        => Assert.Equal(LinkThreat.NetworkPath, LinkRules.Classify(target));

    [Theory]
    [InlineData("file:///c:/x")]
    [InlineData(" file:///c:/x")]
    [InlineData("fi\tle:///c:/x")]
    [InlineData("FILE:x")]
    [InlineData("file%3A///c:/x")]
    [InlineData("%66ile:x")]
    [InlineData("java\u0000script:alert(1)")]
    [InlineData("ms-msdt:/id")]
    [InlineData("search-ms:query=x")]
    [InlineData(@"C:\x.exe")]
    [InlineData("url:http://example.com")]
    [InlineData(" \t ")]
    public void SchemeThatIsNotWebMailOrPhone_IsRefused(string target)
        => Assert.Equal(LinkThreat.Scheme, LinkRules.Classify(target));

    [Theory]
    [InlineData("")]
    [InlineData("https://example.com/a:b?x=//y")]
    [InlineData("HTTP://EXAMPLE.COM")]
    [InlineData("mailto:someone@example.com")]
    [InlineData("tel:+966500000000")]
    [InlineData("page.html?x=a:b")]
    [InlineData("folder/My%20Report.docx")]
    [InlineData("/docs/index.html")]
    [InlineData("#Sheet1!A1")]
    [InlineData("100%")]
    [InlineData("تقرير.pdf")]
    public void OrdinaryLink_IsAccepted(string target)
        => Assert.Equal(LinkThreat.None, LinkRules.Classify(target));
}
