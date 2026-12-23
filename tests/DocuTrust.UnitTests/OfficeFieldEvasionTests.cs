using DocuTrust.Core.Services;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>
/// DT-065: field codes that Word runs but the scanner read differently. How Word reads each form was measured with
/// Word itself, using harmless PAGE and QUOTE fields. Service names are placeholders.
/// </summary>
public class OfficeFieldEvasionTests
{
    private const string Begin = "<w:r><w:fldChar w:fldCharType=\"begin\"/></w:r>";
    private const string Separate = "<w:r><w:fldChar w:fldCharType=\"separate\"/></w:r>";
    private const string End = "<w:r><w:fldChar w:fldCharType=\"end\"/></w:r>";
    private const string Result = Separate + "<w:r><w:t>result</w:t></w:r>" + End;

    private const string Dde = " DDEAUTO BenignService topic ";
    private const string Decoy = " QUOTE z ";
    private const string Hidden = "<w:rPr><w:vanish/></w:rPr>";
    private const string Change = "w:id=\"1\" w:author=\"a\" w:date=\"2026-01-01T00:00:00Z\"";
    private const string Compatibility = "xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:zz=\"urn:unknown\"";

    private static string Code(string text) => $"<w:instrText xml:space=\"preserve\">{text}</w:instrText>";

    private static string Run(string text, string properties = "") => $"<w:r>{properties}{Code(text)}</w:r>";

    private static string Field(string code) => $"<w:p>{Begin}{code}{Result}</w:p>";

    private static Task<Core.Models.DocuTrustFileCheckResult> Scan(OoxmlBuilder document)
        => new DocuTrustOfficeScanner().ScanFileContentAsync(TestFiles.FormFile(document.Build(), "a.docx"));

    public static TheoryData<string, string> HiddenFields => new()
    {
        { "code in ordinary text", Field($"<w:r><w:t xml:space=\"preserve\">{Dde}</w:t></w:r>") },
        { "half of the name in ordinary text", Field(Run(" DDE") + "<w:r><w:t>AUTO</w:t></w:r>" + Run(" BenignService topic")) },
        { "tab after the name", Field($"<w:r>{Code("DDEAUTO")}<w:tab/>{Code("BenignService topic")}</w:r>") },
        { "line break after the name", Field($"<w:r>{Code("DDEAUTO")}<w:br/>{Code("BenignService topic")}</w:r>") },
        { "carriage return after the name", Field($"<w:r>{Code("DDEAUTO")}<w:cr/>{Code("BenignService topic")}</w:r>") },
        { "paragraph end after the name", $"<w:p>{Begin}{Run("DDEAUTO")}</w:p><w:p>{Run("BenignService topic")}{Result}</w:p>" },
        { "ideographic space around the name", Field(Run("\u3000DDEAUTO\u3000BenignService topic")) },
        { "white space that Word drops", Field("<w:r><w:instrText> DDE </w:instrText></w:r><w:r><w:instrText> AUTO </w:instrText></w:r>" + Run(" BenignService topic")) },
        { "inherited xml:space", Field("<w:r xml:space=\"preserve\"><w:instrText>DDE </w:instrText></w:r>" + Run("AUTO BenignService topic")) },
        { "deleted text in front", Field($"<w:del {Change}><w:r><w:delInstrText xml:space=\"preserve\">{Decoy}</w:delInstrText></w:r></w:del>" + Run(Dde)) },
        { "moved text in front", Field($"<w:moveFrom {Change}>{Run(Decoy)}</w:moveFrom>" + Run(Dde)) },
        { "deleted paragraph mark in the name", $"<w:p><w:pPr><w:rPr><w:del {Change}/></w:rPr></w:pPr>{Begin}{Run("DDE")}</w:p><w:p>{Run("AUTO BenignService topic")}{Result}</w:p>" },
        { "deletion that a person can reject", Field($"<w:del {Change}><w:r><w:delInstrText xml:space=\"preserve\">{Dde}</w:delInstrText></w:r></w:del>" + Run(" PAGE ")) },
        { "hidden text in front", Field(Run(Decoy, Hidden) + Run(Dde)) },
        { "hidden text in the name", Field(Run("DDE") + Run("x", Hidden) + Run("AUTO BenignService topic")) },
        { "alternatives in a run", Field($"<w:r><mc:AlternateContent {Compatibility}><mc:Choice Requires=\"zz\">{Code(Decoy)}</mc:Choice><mc:Fallback>{Code(Dde)}</mc:Fallback></mc:AlternateContent></w:r>") },
        { "alternatives around runs", Field($"<mc:AlternateContent {Compatibility}><mc:Choice Requires=\"zz\">{Run(Decoy)}</mc:Choice><mc:Fallback>{Run(Dde)}</mc:Fallback></mc:AlternateContent>") },
        { "unknown element around the decoy", Field($"<zz:x xmlns:zz=\"urn:unknown\">{Run(Decoy)}</zz:x>" + Run(Dde)) },
        { "unknown element around the marks", Field(Run("QUOTE z") + $"<zz:x xmlns:zz=\"urn:unknown\">{Separate}{End}{Begin}</zz:x>" + Run(Dde)) },
        { "element inside the code", Field($"<w:r><w:instrText>DDE<zz:x xmlns:zz=\"urn:unknown\">x</zz:x>AUTO BenignService topic</w:instrText></w:r>") },
        { "mark of an unknown type", Field(Run("DDE") + "<w:r><w:fldChar w:fldCharType=\"SEPARATE\"/></w:r>" + Run("AUTO BenignService topic")) },
        { "ruby text in the code", Field($"<w:r><w:rPr><w:vanish/></w:rPr><w:ruby><w:rt><w:r><w:t>a</w:t></w:r></w:rt></w:ruby>{Code(Decoy)}</w:r>" + Run(Dde)) },
        { "decoy attribute of an unknown namespace", $"<w:p><w:fldSimple xmlns:zz=\"urn:unknown\" zz:instr=\"PAGE\" w:instr=\"{Dde}\"/></w:p>" },
        { "decoy attribute without a namespace", $"<w:p><w:fldSimple instr=\"PAGE\" w:instr=\"{Dde}\"/></w:p>" },
        { "field in a text box inside a result", $"<w:p>{Begin}{Run(" PAGE ")}{Separate}<w:r><w:pict><w:txbxContent>{Field(Run(Dde))}</w:txbxContent></w:pict></w:r>{End}</w:p>" },
        { "field left open in a text box", $"<w:p><w:r><w:pict><w:txbxContent><w:p>{Begin}{Run(Dde)}</w:p></w:txbxContent></w:pict></w:r></w:p>" },
    };

    [Theory]
    [MemberData(nameof(HiddenFields))]
    public async Task HiddenDdeField_IsDetected(string form, string body)
    {
        var result = await Scan(OoxmlBuilder.Word(body));

        Assert.False(result.IsClean, form);
        Assert.Contains("Field", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    // The style part may come before or after the text, and a style can inherit the property.
    [Theory]
    [InlineData("<w:style w:type=\"character\" w:styleId=\"S\"><w:rPr><w:vanish/></w:rPr></w:style>")]
    [InlineData("<w:style w:type=\"character\" w:styleId=\"S\"><w:basedOn w:val=\"Base\"/></w:style>"
        + "<w:style w:type=\"character\" w:styleId=\"Base\"><w:basedOn w:val=\"S\"/><w:rPr><w:vanish/></w:rPr></w:style>")]
    public async Task DecoyHiddenByAStyle_IsDetected(string styles)
    {
        var body = Field(Run(Decoy, "<w:rPr><w:rStyle w:val=\"S\"/></w:rPr>") + Run(Dde));

        var result = await Scan(OoxmlBuilder.Word(body).Part("word/styles.xml", $"<w:styles xmlns:w=\"{OoxmlBuilder.WordNs}\">{styles}</w:styles>"));

        Assert.False(result.IsClean);
        Assert.Contains("hidden text", result.Message);
    }

    [Fact]
    public async Task WordPartInsideAnUnknownRootElement_IsReadAsAWordPart()
    {
        var notes = $"<zz:x xmlns:zz=\"urn:unknown\"><w:footnotes xmlns:w=\"{OoxmlBuilder.WordNs}\">{Field($"<w:r><w:t>{Dde}</w:t></w:r>")}</w:footnotes></zz:x>";

        var result = await Scan(OoxmlBuilder.Word().Part("word/footnotes.xml", notes));

        Assert.False(result.IsClean);
    }

    public static TheoryData<string, string> OrdinaryFields => new()
    {
        { "edited with change tracking", Field($"<w:del {Change}><w:r><w:delInstrText xml:space=\"preserve\"> PAGE </w:delInstrText></w:r></w:del><w:ins {Change}>{Run(" NUMPAGES ")}</w:ins>") },
        { "wholly hidden", $"<w:p><w:r>{Hidden}<w:fldChar w:fldCharType=\"begin\"/></w:r>{Run(" XE \"DDE\" ", Hidden)}<w:r>{Hidden}<w:fldChar w:fldCharType=\"end\"/></w:r></w:p>" },
        { "hidden before a tracked change", Field(Run(" PAGE ") + Run(" \\* MERGEFORMAT ", $"<w:rPr><w:rPrChange {Change}><w:rPr><w:vanish/></w:rPr></w:rPrChange></w:rPr>")) },
        { "partly in another visible style", Field(Run(" PAGE ") + Run(" \\* MERGEFORMAT ", "<w:rPr><w:rStyle w:val=\"PageNumber\"/></w:rPr>")) },
        { "page number in a text box inside a result", $"<w:p>{Begin}{Run(" IF 1 = 1 ")}<w:r><mc:AlternateContent {Compatibility}><mc:Choice Requires=\"zz\"><w:pict><w:txbxContent>{Field(Run(" PAGE "))}</w:txbxContent></w:pict></mc:Choice></mc:AlternateContent></w:r>{Result}</w:p>" },
        { "ruby text in the result", $"<w:p>{Begin}{Run(" HYPERLINK \"https://example.com\" ")}{Separate}<w:r><w:ruby><w:rt><w:r><w:t>a</w:t></w:r></w:rt><w:rubyBase><w:r><w:t>b</w:t></w:r></w:rubyBase></w:ruby></w:r>{End}</w:p>" },
        { "tab stops in the paragraphs of a code", $"<w:p>{Begin}{Run(" IF 1 = 1 \"a")}</w:p><w:p><w:pPr><w:tabs><w:tab w:val=\"left\" w:pos=\"10\"/></w:tabs></w:pPr>{Run("b\" \"c\" ")}{Result}</w:p>" },
        { "the word in visible text", $"<w:p><w:r><w:t>DDEAUTO</w:t></w:r></w:p>{Field(Run(" PAGE "))}" },
    };

    [Theory]
    [MemberData(nameof(OrdinaryFields))]
    public async Task OrdinaryField_IsClean(string form, string body)
    {
        var document = OoxmlBuilder.Word(body).Part("word/styles.xml",
            $"<w:styles xmlns:w=\"{OoxmlBuilder.WordNs}\"><w:style w:type=\"character\" w:styleId=\"PageNumber\"/><w:style w:type=\"character\" w:styleId=\"Other\"><w:rPr><w:vanish/></w:rPr></w:style></w:styles>");

        var result = await Scan(document);

        Assert.True(result.IsClean, $"{form}: {result.Message}");
    }
}
