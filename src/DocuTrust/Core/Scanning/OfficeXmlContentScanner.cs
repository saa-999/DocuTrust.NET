using System.Text;
using System.Xml;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Streams one OOXML XML part (any part: body, headers, footnotes, comments, glossary, sheets, slides…) and
/// looks for active content: Word field codes (DDE, remote files), Excel DDE links and formulas, connections that
/// refresh by themselves, PowerPoint program actions and ribbons that call macros.
/// Malformed XML or a DTD throws <see cref="XmlException"/>, which callers treat as a failed (not clean) scan.
/// </summary>
internal static class OfficeXmlContentScanner
{
    private const int MaxFormulaLength = 64 * 1024;

    private const string ExcelDdeMessage = "Excel DDE link or DDE formula detected.";
    private const string ExcelOleLinkMessage = "Excel external OLE link detected.";
    private const string AutoRefreshMessage = "Data connection that fetches external data by itself detected.";
    private const string RibbonMessage = "Custom ribbon that calls macros detected.";

    private static readonly HashSet<string> SpreadsheetNamespaces = new(StringComparer.Ordinal)
    {
        "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
        "http://purl.oclc.org/ooxml/spreadsheetml/main",
    };

    /// <param name="stream">The part.</param>
    /// <param name="styles">Shared by all parts of the package, because Word's styles are in a part of their own.</param>
    /// <param name="token">Stops the scan.</param>
    /// <returns>A threat message or null.</returns>
    public static string? Scan(Stream stream, WordHiddenStyles styles, CancellationToken token)
    {
        using var reader = SafeXml.Create(stream);

        var fields = new WordFieldReader(styles);
        var formula = new StringBuilder(); // reused: a sheet can have a formula in every cell
        bool inFormula = false;
        long nodes = 0;
        bool ribbon = false;

        while (reader.Read())
        {
            if ((++nodes & 0x3FF) == 0)
                token.ThrowIfCancellationRequested();

            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                {
                    if (fields.Start(reader) is { } startThreat)
                        return startThreat;

                    var name = reader.LocalName;
                    ribbon |= reader.Depth == 0 && name == "customUI";
                    if (ribbon && CallsMacro(reader))
                        return RibbonMessage;

                    switch (name)
                    {
                        case "ddeLink":
                            return ExcelDdeMessage;

                        case "oleLink":
                            return ExcelOleLinkMessage;

                        case "hlinkClick":
                        case "hlinkHover":
                        case "hlinkMouseOver":
                        case "cNvPr":
                            if (OfficeXml.GetAttribute(reader, "action") is { } action
                                && (action.StartsWith("ppaction://program", StringComparison.OrdinalIgnoreCase)
                                    || action.StartsWith("ppaction://macro", StringComparison.OrdinalIgnoreCase)))
                                return "PowerPoint run-program/macro action (ppaction) detected.";
                            break;

                        case "connection" when SpreadsheetNamespaces.Contains(reader.NamespaceURI):
                            if (OfficeXml.IsOn(OfficeXml.GetAttribute(reader, "refreshOnLoad")) || OfficeXml.IsOn(OfficeXml.GetAttribute(reader, "interval")))
                                return AutoRefreshMessage;
                            break;

                        case "queryTable" when SpreadsheetNamespaces.Contains(reader.NamespaceURI):
                            if (OfficeXml.IsOn(OfficeXml.GetAttribute(reader, "refreshOnLoad")))
                                return AutoRefreshMessage;
                            break;

                        case "webPr":
                            if (OfficeXml.GetAttribute(reader, "url") is { } url && LinkRules.Classify(url) != LinkThreat.None)
                                return "Web data connection with a network path or suspicious scheme detected.";
                            break;

                        case "f":
                        case "definedName":
                            if (!reader.IsEmptyElement && SpreadsheetNamespaces.Contains(reader.NamespaceURI))
                            {
                                formula.Clear();
                                inFormula = true;
                            }
                            break;
                    }
                    break;
                }

                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    if (inFormula)
                    {
                        formula.Append(reader.Value);
                        if (formula.Length > MaxFormulaLength)
                            return "Field code or formula exceeds the inspection size limit.";
                    }
                    else if (fields.ReadsText && fields.Text(reader.Value) is { } textThreat)
                    {
                        return textThreat;
                    }
                    break;

                case XmlNodeType.EndElement:
                    if (fields.End(reader) is { } endThreat)
                        return endThreat;
                    if (inFormula && reader.LocalName is "f" or "definedName")
                    {
                        inFormula = false;
                        if (IsDdeFormula(formula))
                            return ExcelDdeMessage;
                    }
                    break;
            }
        }
        return fields.Complete();
    }

    /// <summary>
    /// In Excel formulas '|' only appears outside string literals and quoted sheet names in DDE references
    /// (<c>service|'topic'!item</c>).
    /// </summary>
    private static bool IsDdeFormula(StringBuilder formula)
    {
        bool inString = false, inSheetName = false;
        foreach (var chunk in formula.GetChunks())
        {
            foreach (char c in chunk.Span)
            {
                if (c == '"' && !inSheetName)
                    inString = !inString;
                else if (c == '\'' && !inString)
                    inSheetName = !inSheetName;
                else if (c == '|' && !inString && !inSheetName)
                    return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Ribbon callbacks (<c>onLoad</c>, <c>onAction</c>, <c>getVisible</c>, <c>loadImage</c>) name a macro to run, which
    /// may live in another file: <c>onLoad="\\host\x.dotm!Run"</c>. A document without macros has no use for them.
    /// </summary>
    private static bool CallsMacro(XmlReader reader)
    {
        if (!reader.HasAttributes)
            return false;

        bool found = false;
        while (!found && reader.MoveToNextAttribute())
        {
            var name = reader.LocalName;
            found = reader.Prefix.Length == 0
                && (name == "loadImage"
                    || (name.Length > 3 && name.StartsWith("get", StringComparison.Ordinal) && char.IsUpper(name[3]))
                    || (name.Length > 2 && name.StartsWith("on", StringComparison.Ordinal) && char.IsUpper(name[2])));
        }
        reader.MoveToElement();
        return found;
    }
}
