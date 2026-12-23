using System.Text;
using System.Xml;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Rebuilds the field codes of a Word part from its runs and judges each one with <see cref="FieldInstruction"/>.
/// </summary>
/// <remarks>
/// <para>What counts is the code that Word runs, so this class follows what Word was seen to do: ordinary text
/// (<c>w:t</c>) between the "begin" and "separate" marks is part of the code, deleted and hidden text is not, tabs,
/// line breaks and paragraph marks separate words, and white space at the ends of a text element counts only when that
/// element says <c>xml:space="preserve"</c>. Every difference would let a harmless word in front of <c>DDEAUTO</c>, or
/// a letter inside it, hide the field.</para>
/// <para>A code with deletions is judged twice, with and without them, because a person can still reject a deletion.
/// Text that some readers use and others skip (alternatives, unknown elements, text that is partly hidden) has no single
/// meaning, so a code that contains it is refused.</para>
/// </remarks>
internal sealed class WordFieldReader
{
    private const int MaxFieldNesting = 32;
    private const int MaxCodeLength = 64 * 1024;
    private const string XmlWhiteSpace = " \t\r\n";

    private const string TooDeepMessage = "Field codes are nested too deeply.";
    private const string TooLongMessage = "Field code or formula exceeds the inspection size limit.";
    private const string UnclearMessage = "Field code with alternative or unknown content (obfuscation) detected.";
    internal const string HiddenMessage = "Field code partly written in hidden text (obfuscation) detected.";
    private const string MarkMessage = "Field mark of an unknown type detected.";

    private readonly WordHiddenStyles _styles;
    private readonly Stack<Story> _stories = new([new Story(depth: -1)]);
    private readonly Stack<Branch> _branches = new();
    private readonly StringBuilder _text = new();
    private int _branchCount;
    private bool _isWordPart;

    // The reader hands out one string object per namespace, so most lookups are a pointer comparison.
    private string? _lastNamespace;
    private bool _lastIsOffice;

    // Depth of the open element of each kind, or -1.
    private int _textDepth = -1;
    private int _deletedDepth = -1;
    private int _paragraphPropertiesDepth = -1;
    private int _oldPropertiesDepth = -1;
    private bool _keepEdges;
    private bool _textIsDeleted;

    public WordFieldReader(WordHiddenStyles styles)
    {
        _styles = styles;
    }

    /// <summary>One field that has begun and not ended.</summary>
    private sealed class Field(int branch, bool inResult)
    {
        /// <summary>Everything written in the code.</summary>
        public readonly StringBuilder All = new();

        /// <summary>The code without its deleted text; null while nothing in it is deleted.</summary>
        public StringBuilder? Live;

        public readonly int Branch = branch;
        public bool InResult = inResult;
        public bool HasHiddenText;
        public bool HasVisibleText;
        public string? Style; // of the first run with text
    }

    /// <summary>The document or the content of one text box. Fields do not reach from one into the other.</summary>
    private sealed class Story(int depth)
    {
        public readonly int Depth = depth;
        public readonly Stack<Field> Fields = new();
        public bool RunIsHidden;
        public string? RunStyle;
        public bool ParagraphMarkIsHidden;
        public bool ParagraphMarkIsDeleted;

        public bool InCode => Fields.TryPeek(out var innermost) && !innermost.InResult;
    }

    /// <summary>An element whose content Word may skip, or the result of a simple field (<c>OpenFields</c> ≥ 0).</summary>
    private readonly record struct Branch(int Id, int Depth, int OpenFields);

    /// <summary>True while the text that follows belongs to a field code.</summary>
    public bool ReadsText => _textDepth >= 0;

    private int CurrentBranch => _branches.TryPeek(out var branch) ? branch.Id : 0;

    /// <summary>Handles a start tag. Returns a threat message or null.</summary>
    public string? Start(XmlReader reader)
    {
        if (reader.Depth == 0)
            _isWordPart = OfficeXml.IsWord(reader.NamespaceURI);
        if (_textDepth >= 0)
            return UnclearMessage; // a code is plain text: Word uses some elements inside it and skips others

        if (!IsOfficeElement(reader.NamespaceURI))
        {
            if (!reader.IsEmptyElement)
                _branches.Push(new Branch(++_branchCount, reader.Depth, OpenFields: -1));
            return null;
        }

        var story = _stories.Peek();
        switch (reader.LocalName)
        {
            case "fldChar":
                return FieldMark(OfficeXml.GetAttribute(reader, "fldCharType"), story);

            case "fldSimple":
                return FieldInstruction.FindThreat(OfficeXml.GetAttribute(reader, "instr")) ?? SimpleField(reader, story);

            case "instrText":
            case "delInstrText":
            case "t" when _isWordPart && story.InCode:
                if (!reader.IsEmptyElement)
                {
                    _textDepth = reader.Depth;
                    _keepEdges = reader.GetAttribute("xml:space") == "preserve"; // Word ignores an inherited one
                    _textIsDeleted = _deletedDepth >= 0 || reader.LocalName == "delInstrText";
                    _text.Clear();
                }
                break;

            case "tab" when _paragraphPropertiesDepth < 0:
            case "br":
            case "cr":
                return Append(story, " ", _deletedDepth >= 0, story.RunIsHidden);

            case "p":
                story.ParagraphMarkIsHidden = story.ParagraphMarkIsDeleted = false;
                if (reader.IsEmptyElement)
                    return Append(story, "\r", isDeleted: false, isHidden: false);
                break;

            case "r":
                story.RunIsHidden = false;
                story.RunStyle = null;
                break;

            // Word turns ruby text into a field of its own.
            case "ruby" when story.InCode:
                return UnclearMessage;
            case "ruby" when !reader.IsEmptyElement:
            case "txbxContent" when !reader.IsEmptyElement:
                _stories.Push(new Story(reader.Depth));
                break;

            default:
                ReadProperties(reader, story);
                break;
        }
        return null;
    }

    /// <summary>Formatting and change tracking, which decide whether Word skips a text.</summary>
    private void ReadProperties(XmlReader reader, Story story)
    {
        if (_oldPropertiesDepth >= 0)
            return;

        switch (reader.LocalName)
        {
            case "rPrChange" when !reader.IsEmptyElement: // holds the formatting before a tracked change
                _oldPropertiesDepth = reader.Depth;
                break;

            case "pPr" when !reader.IsEmptyElement && _paragraphPropertiesDepth < 0:
                _paragraphPropertiesDepth = reader.Depth;
                break;

            case "del":
            case "moveFrom":
                if (_paragraphPropertiesDepth >= 0)
                    story.ParagraphMarkIsDeleted = true;
                else if (_deletedDepth < 0 && !reader.IsEmptyElement)
                    _deletedDepth = reader.Depth;
                break;

            case "vanish" when OfficeXml.IsOn(OfficeXml.GetAttribute(reader, "val") ?? "1"):
                if (_paragraphPropertiesDepth >= 0)
                    story.ParagraphMarkIsHidden = true;
                else
                    story.RunIsHidden = true;
                _styles.HideCurrent();
                break;

            case "rStyle" when _paragraphPropertiesDepth < 0:
                story.RunStyle = OfficeXml.GetAttribute(reader, "val");
                break;

            case "style":
                _styles.Begin(OfficeXml.GetAttribute(reader, "styleId"));
                break;

            case "basedOn":
                _styles.BaseCurrentOn(OfficeXml.GetAttribute(reader, "val"));
                break;
        }
    }

    /// <summary>Handles text while <see cref="ReadsText"/> is true. Returns a threat message or null.</summary>
    public string? Text(string value)
    {
        _text.Append(value);
        return _text.Length > MaxCodeLength ? TooLongMessage : null;
    }

    /// <summary>Handles an end tag. Returns a threat message or null.</summary>
    public string? End(XmlReader reader)
    {
        int depth = reader.Depth;
        var story = _stories.Peek();

        if (depth == _textDepth)
        {
            _textDepth = -1;
            return EndText(story);
        }
        if (_branches.TryPeek(out var branch) && depth == branch.Depth)
        {
            _branches.Pop();
            return branch.OpenFields < 0 ? null : Close(story, branch.OpenFields);
        }
        if (depth == story.Depth)
        {
            _stories.Pop();
            return Close(story, openFields: 0);
        }

        if (depth == _deletedDepth)
            _deletedDepth = -1;
        else if (depth == _oldPropertiesDepth)
            _oldPropertiesDepth = -1;
        else if (depth == _paragraphPropertiesDepth)
            _paragraphPropertiesDepth = -1;
        else if (story.InCode && reader.LocalName == "p")
            return Append(story, "\r", story.ParagraphMarkIsDeleted, story.ParagraphMarkIsHidden);
        else if (reader.LocalName == "style")
            _styles.End();
        return null;
    }

    /// <summary>Judges the fields that are still open at the end of the part.</summary>
    public string? Complete()
    {
        while (_stories.TryPop(out var story))
            if (Close(story, openFields: 0) is { } threat)
                return threat;
        return null;
    }

    private bool IsOfficeElement(string xmlNamespace)
    {
        if (!_isWordPart)
            return true;
        if (!ReferenceEquals(xmlNamespace, _lastNamespace))
        {
            _lastNamespace = xmlNamespace;
            _lastIsOffice = OfficeXml.IsWord(xmlNamespace) || OfficeXml.IsMath(xmlNamespace);
        }
        return _lastIsOffice;
    }

    private string? FieldMark(string? type, Story story)
    {
        var fields = story.Fields;
        switch (type)
        {
            case "begin":
                if (fields.Count >= MaxFieldNesting)
                    return TooDeepMessage;
                var threat = AppendNestedField(story);
                fields.Push(new Field(CurrentBranch, inResult: false));
                return threat;

            case "separate":
            case "end":
                if (!fields.TryPeek(out var field))
                    return null;
                if (field.Branch != CurrentBranch)
                    return UnclearMessage;
                var found = Judge(field);
                field.InResult = true;
                if (type == "end")
                    fields.Pop();
                return found;

            default:
                return MarkMessage; // Word skips it, other readers may not
        }
    }

    /// <summary>The content of <c>w:fldSimple</c> is the field's result, so it is not part of a code around it.</summary>
    private string? SimpleField(XmlReader reader, Story story)
    {
        if (AppendNestedField(story) is { } threat)
            return threat;
        if (reader.IsEmptyElement)
            return null;
        if (story.Fields.Count >= MaxFieldNesting)
            return TooDeepMessage;
        _branches.Push(new Branch(++_branchCount, reader.Depth, story.Fields.Count));
        story.Fields.Push(new Field(_branchCount, inResult: true));
        return null;
    }

    private string? AppendNestedField(Story story)
        => Append(story, [FieldInstruction.NestedFieldMarker], _deletedDepth >= 0, isHidden: false);

    /// <summary>Adds to the code of the innermost field, if its code is being read.</summary>
    private string? Append(Story story, ReadOnlySpan<char> text, bool isDeleted, bool isHidden)
    {
        if (text.IsEmpty || !story.InCode)
            return null;
        var field = story.Fields.Peek();
        if (field.Branch != CurrentBranch)
            return UnclearMessage;

        if (isDeleted)
            field.Live ??= new StringBuilder().Append(field.All);
        else
            field.Live?.Append(text);
        field.All.Append(text);
        if (field.All.Length > MaxCodeLength)
            return TooLongMessage;

        field.HasHiddenText |= isHidden;
        field.HasVisibleText |= !isHidden && !text.IsWhiteSpace();
        return field.HasHiddenText && field.HasVisibleText ? HiddenMessage : null;
    }

    private string? EndText(Story story)
    {
        var text = _text.ToString();
        if (!story.InCode)
            return FieldInstruction.FindThreat(text); // a code outside any field

        if (!string.IsNullOrWhiteSpace(text))
            NoteStyle(story.Fields.Peek(), story.RunStyle);
        if (_keepEdges)
            return Append(story, text, _textIsDeleted, story.RunIsHidden);

        // The edges stay in the full text, as if they were deleted.
        var core = text.AsSpan().Trim(XmlWhiteSpace);
        if (core.IsEmpty)
            return Append(story, text, isDeleted: true, story.RunIsHidden);
        int start = text.AsSpan().IndexOfAnyExcept(XmlWhiteSpace);
        return Append(story, text.AsSpan(0, start), isDeleted: true, story.RunIsHidden)
            ?? Append(story, core, _textIsDeleted, story.RunIsHidden)
            ?? Append(story, text.AsSpan(start + core.Length), isDeleted: true, story.RunIsHidden);
    }

    /// <summary>A style can hide text as well. Whether it does is known only when all parts have been read.</summary>
    private void NoteStyle(Field field, string? style)
    {
        if (!field.HasHiddenText && !field.HasVisibleText)
        {
            field.Style = style;
        }
        else if (!string.Equals(field.Style, style, StringComparison.OrdinalIgnoreCase))
        {
            _styles.UsedInPartOfACode(style);
            _styles.UsedInPartOfACode(field.Style);
        }
    }

    private static string? Close(Story story, int openFields)
    {
        while (story.Fields.Count > openFields)
            if (Judge(story.Fields.Pop()) is { } threat)
                return threat;
        return null;
    }

    private static string? Judge(Field field)
    {
        if (field.InResult)
            return null;
        return FieldInstruction.FindThreat(field.All.ToString())
            ?? (field.Live == null ? null : FieldInstruction.FindThreat(field.Live.ToString()));
    }
}
