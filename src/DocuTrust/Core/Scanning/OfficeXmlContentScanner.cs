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
    private const int MaxFieldNesting = 32;
    private const int MaxCapturedChars = 64 * 1024;

    private const string ExcelDdeMessage = "Excel DDE link or DDE formula detected.";
    private const string ExcelOleLinkMessage = "Excel external OLE link detected.";
    private const string AutoRefreshMessage = "Data connection that fetches external data by itself detected.";
    private const string RibbonMessage = "Custom ribbon that calls macros detected.";

    private static readonly HashSet<string> SpreadsheetNamespaces = new(StringComparer.Ordinal)
    {
        "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
        "http://purl.oclc.org/ooxml/spreadsheetml/main",
    };

    public static string? Scan(Stream stream, CancellationToken token)
    {
        using var reader = SafeXml.Create(stream);

        var fields = new Stack<StringBuilder?>();        // open complex fields; null once past "separate"
        StringBuilder? capture = null;                    // text of the element being captured
        var captureKind = Capture.None;
        var formula = new StringBuilder();                // reused: a sheet can have a formula in every cell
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
                    var name = reader.LocalName;
                    ribbon |= reader.Depth == 0 && name == "customUI";
                    if (ribbon && CallsMacro(reader))
                        return RibbonMessage;

                    switch (name)
                    {
                        case "fldSimple":
                            if (FieldInstruction.FindThreat(GetAttribute(reader, "instr")) is { } simpleThreat)
                                return simpleThreat;
                            break;

                        case "fldChar":
                            var type = GetAttribute(reader, "fldCharType");
                            if (string.Equals(type, "begin", StringComparison.OrdinalIgnoreCase))
                            {
                                if (fields.Count >= MaxFieldNesting)
                                    return "Field codes are nested too deeply.";
                                if (fields.Count > 0)
                                    fields.Peek()?.Append(FieldInstruction.NestedFieldMarker);
                                fields.Push(new StringBuilder());
                            }
                            else if (fields.Count > 0 && (string.Equals(type, "separate", StringComparison.OrdinalIgnoreCase)
                                                          || string.Equals(type, "end", StringComparison.OrdinalIgnoreCase)))
                            {
                                var instruction = fields.Pop();
                                if (instruction != null && FieldInstruction.FindThreat(instruction.ToString()) is { } fieldThreat)
                                    return fieldThreat;
                                if (string.Equals(type, "separate", StringComparison.OrdinalIgnoreCase))
                                    fields.Push(null); // result region until "end"
                            }
                            break;

                        case "instrText":
                        case "delInstrText":
                            if (!reader.IsEmptyElement)
                            {
                                capture = fields.Count > 0 && fields.Peek() != null ? fields.Peek() : new StringBuilder();
                                captureKind = fields.Count > 0 && fields.Peek() != null ? Capture.FieldInstruction : Capture.LooseInstruction;
                            }
                            break;

                        case "ddeLink":
                            return ExcelDdeMessage;

                        case "oleLink":
                            return ExcelOleLinkMessage;

                        case "hlinkClick":
                        case "hlinkHover":
                        case "hlinkMouseOver":
                        case "cNvPr":
                            if (GetAttribute(reader, "action") is { } action
                                && (action.StartsWith("ppaction://program", StringComparison.OrdinalIgnoreCase)
                                    || action.StartsWith("ppaction://macro", StringComparison.OrdinalIgnoreCase)))
                                return "PowerPoint run-program/macro action (ppaction) detected.";
                            break;

                        case "connection" when SpreadsheetNamespaces.Contains(reader.NamespaceURI):
                            if (IsOn(reader, "refreshOnLoad") || IsOn(reader, "interval"))
                                return AutoRefreshMessage;
                            break;

                        case "queryTable" when SpreadsheetNamespaces.Contains(reader.NamespaceURI):
                            if (IsOn(reader, "refreshOnLoad"))
                                return AutoRefreshMessage;
                            break;

                        case "webPr":
                            if (GetAttribute(reader, "url") is { } url && LinkRules.Classify(url) != LinkThreat.None)
                                return "Web data connection with a network path or suspicious scheme detected.";
                            break;

                        case "f":
                        case "definedName":
                            if (!reader.IsEmptyElement && SpreadsheetNamespaces.Contains(reader.NamespaceURI))
                            {
                                capture = formula.Clear();
                                captureKind = Capture.Formula;
                            }
                            break;
                    }
                    break;
                }

                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    if (capture != null)
                    {
                        capture.Append(reader.Value);
                        if (capture.Length > MaxCapturedChars)
                            return "Field code or formula exceeds the inspection size limit.";
                    }
                    break;

                case XmlNodeType.EndElement:
                    if (capture != null && reader.LocalName is "instrText" or "delInstrText" or "f" or "definedName")
                    {
                        var captured = capture;
                        var kind = captureKind;
                        capture = null;
                        captureKind = Capture.None;

                        if (kind == Capture.LooseInstruction && FieldInstruction.FindThreat(captured.ToString()) is { } looseThreat)
                            return looseThreat;
                        if (kind == Capture.Formula && IsDdeFormula(captured))
                            return ExcelDdeMessage;
                    }
                    break;
            }
        }

        // Fields left open at the end of the part are still evaluated.
        foreach (var open in fields)
        {
            if (open != null && FieldInstruction.FindThreat(open.ToString()) is { } openThreat)
                return openThreat;
        }
        return null;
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

    /// <summary>True when an xsd:boolean or a number is present and not zero; unknown spellings count as on.</summary>
    private static bool IsOn(XmlReader reader, string localName)
        => GetAttribute(reader, localName)?.Trim() is { } value && value is not ("" or "0" or "false");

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

    private static string? GetAttribute(XmlReader reader, string localName)
    {
        if (!reader.HasAttributes)
            return null;

        string? value = null;
        while (reader.MoveToNextAttribute())
        {
            if (reader.LocalName == localName)
            {
                value = reader.Value;
                break;
            }
        }
        reader.MoveToElement();
        return value;
    }

    private enum Capture
    {
        None,
        FieldInstruction,
        LooseInstruction,
        Formula,
    }
}
