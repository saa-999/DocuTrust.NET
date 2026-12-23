using System.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Defense in depth for PDFs: a byte-level tokenizer that looks for dangerous PDF names anywhere outside stream
/// bodies, including unreferenced objects and earlier incremental-update revisions that a parser never surfaces.
/// Names are decoded (<c>/J#61vaScript</c> → <c>JavaScript</c>) and compared case-insensitively. Feed the file in
/// order with <see cref="Feed"/> and call <see cref="Complete"/> at the end.
/// </summary>
/// <remarks>
/// <para>Stream bodies are skipped, because compressed or binary data would produce false positives. That makes the
/// skip itself the thing to attack: whatever convinces this class that a stream has started is never looked at. So a
/// body starts only where a parser would start one — the word <c>stream</c> straight after <c>&gt;&gt;</c>, outside
/// comments and strings — and ends at <c>endstream</c> or at the next object header, whichever comes first.</para>
/// <para>Every other doubt is settled by looking at more, not less: names are matched in comments and strings too, and
/// malformed input that confuses the tokenizer makes it miss the start of a body, not invent one.</para>
/// <para>An object must hold exactly one value. Of "4 0 obj &lt;&lt;…&gt;&gt; &lt;&lt;…&gt;&gt; endobj" some readers use the first and
/// PdfPig uses the last, so the checks would run on a value that the person who opens the file never sees.</para>
/// </remarks>
internal sealed class PdfRawScanner
{
    /// <summary>Longer than every name of interest; a longer name cannot match.</summary>
    private const int MaxNameLength = 64;

    /// <summary>Bytes of a stream body kept so an end marker split across two chunks is still recognised.</summary>
    private const int CarryLength = 16;

    private static readonly string[] SuspiciousNames =
    [
        "Launch", "EmbeddedFile", "EmbeddedFiles", "EF", "FileAttachment", "RichMedia", "RichMediaExecute",
        "RichMediaContent", "XFA", "AA", "ImportData", "GoToE", "GoToR", "SubmitForm", "Rendition", "Sound",
        "Movie", "Screen", "3D",
    ];

    private static readonly string[] ScriptNames = ["JavaScript", "JS"];

    // Names of interest grouped by length: a lookup compares at most a handful of candidates and allocates nothing.
    private static readonly string[][] NamesByLength = Enumerable.Range(0, MaxNameLength + 1)
        .Select(length => SuspiciousNames.Concat(ScriptNames).Append("Encrypt").Append("F").Where(n => n.Length == length).ToArray())
        .ToArray();

    private const uint ZipLocalFileHeader = 0x504B0304;       // "PK\x03\x04"
    private const uint ZipEndOfCentralDirectory = 0x504B0506; // "PK\x05\x06"

    private readonly bool _insideObjectStream;

    // Name recogniser. It sees every byte outside stream bodies, whatever the tokenizer below makes of it.
    private readonly byte[] _name = new byte[MaxNameLength];
    private NameState _nameState;
    private int _nameLength;
    private bool _nameOverflow;
    private int _hexHigh;

    // Tokenizer. Its only job is to know where a real stream body starts.
    private Lexeme _lexeme;
    private int _parentheses;
    private bool _escaped;
    private byte _pendingAngle;
    private int _dictionaryDepth;
    private bool _lastTokenClosedDictionary;
    private bool _wordFollowsDictionary;
    private readonly byte[] _word = new byte[9]; // as long as the longest keyword, "startxref"
    private int _wordLength;
    private bool _wordIsName;

    // The values directly inside the current object.
    private bool _inObject;
    private int _values;
    private int _numbers; // how many of the last ones are numbers: "12 0 R" is one value, not three
    private int _arrayDepth;

    // "/F" in a stream's own dictionary means the data is in another file (ISO 32000-1 §7.3.8.2, table 5).
    private bool _fileKey;
    private bool _externalData;

    private bool _inStreamBody;
    private readonly byte[] _carry = new byte[CarryLength];
    private int _carried;
    private uint _lastFourBytes;

    /// <param name="insideObjectStream">
    /// True to scan the decoded content of an object stream, which holds plain objects and never stream bodies.
    /// </param>
    public PdfRawScanner(bool insideObjectStream = false)
    {
        _insideObjectStream = insideObjectStream;
    }

    /// <summary>The first threat found, or null. Scanning continues after a threat so the whole file is read.</summary>
    public string? Threat { get; private set; }

    /// <summary>True when an <c>/Encrypt</c> entry was seen (reported with a raw threat).</summary>
    public bool SawEncrypt { get; private set; }

    private enum NameState : byte
    {
        None,
        Regular,
        HexHigh,
        HexLow,
    }

    private enum Lexeme : byte
    {
        Normal,
        Comment,
        String,
        HexString,
    }

    public void Feed(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            if (_inStreamBody)
            {
                data = SkipStreamBody(data);
                continue;
            }

            int i = 0;
            while (i < data.Length && !_inStreamBody)
            {
                byte b = data[i++];
                CheckForZip(b);
                StepName(b);
                StepToken(b);
            }
            data = data[i..];
        }
    }

    public void Complete()
    {
        if (_nameState != NameState.None)
            EndName();
        _nameState = NameState.None;
        EndObject();
    }

    /// <summary>
    /// A ZIP signature outside stream bodies means a second file format is carried in the same bytes (PDF/ZIP
    /// polyglot): ZIP readers locate the archive from these records regardless of the PDF header.
    /// </summary>
    private void CheckForZip(byte b)
    {
        _lastFourBytes = (_lastFourBytes << 8) | b;
        if (_lastFourBytes is ZipLocalFileHeader or ZipEndOfCentralDirectory && !_insideObjectStream)
            Threat ??= PolyglotMessage;
    }

    internal const string PolyglotMessage = "ZIP archive embedded outside PDF objects (PDF/ZIP polyglot) detected.";

    // ----- names -----

    private void StepName(byte b)
    {
        if (_nameState == NameState.HexHigh)
        {
            _nameState = NameState.Regular;
            if (HexValue(b) is int high)
            {
                _hexHigh = high;
                _nameState = NameState.HexLow;
                return;
            }
            Append((byte)'#');
        }
        else if (_nameState == NameState.HexLow)
        {
            _nameState = NameState.Regular;
            if (HexValue(b) is int low)
            {
                Append((byte)(_hexHigh * 16 + low));
                return;
            }
            Append((byte)'#');
            Append((byte)(_hexHigh < 10 ? '0' + _hexHigh : 'A' + _hexHigh - 10));
        }

        if (_nameState == NameState.Regular)
        {
            if (b == '#')
            {
                _nameState = NameState.HexHigh;
                return;
            }
            if (IsRegular(b))
            {
                Append(b);
                return;
            }
            EndName();
            _nameState = NameState.None;
        }

        // The delimiter that ends one name may start the next ("/AA/JS").
        if (b == '/')
        {
            _nameState = NameState.Regular;
            _nameLength = 0;
            _nameOverflow = false;
        }
    }

    private void Append(byte b)
    {
        if (_nameLength < MaxNameLength)
            _name[_nameLength++] = b;
        else
            _nameOverflow = true;
    }

    private void EndName()
    {
        if (_nameOverflow)
            return;

        var name = _name.AsSpan(0, _nameLength);
        foreach (var candidate in NamesByLength[_nameLength])
        {
            if (!Ascii.EqualsIgnoreCase(name, candidate))
                continue;

            if (candidate == "Encrypt")
                SawEncrypt = true;
            else if (candidate == "F")
                _fileKey = _lexeme == Lexeme.Normal && _dictionaryDepth == 1;
            else
                Threat ??= Describe(candidate);
            return;
        }
    }

    private string Describe(string name)
    {
        var place = _insideObjectStream ? "a compressed object" : "raw file content";
        return ScriptNames.Contains(name)
            ? $"Embedded JavaScript (/{name}) found in {place}."
            : $"Suspicious PDF construct /{name} found in {place}.";
    }

    // ----- tokens -----

    private void StepToken(byte b)
    {
        switch (_lexeme)
        {
            case Lexeme.Comment:
                if (b is (byte)'\r' or (byte)'\n')
                    _lexeme = Lexeme.Normal;
                return;

            case Lexeme.String:
                if (_escaped)
                    _escaped = false;
                else if (b == '\\')
                    _escaped = true;
                else if (b == '(')
                    _parentheses++;
                else if (b == ')' && --_parentheses == 0)
                    _lexeme = Lexeme.Normal;
                return;

            case Lexeme.HexString:
                if (b == '>')
                    _lexeme = Lexeme.Normal;
                return;
        }

        if (_pendingAngle != 0 && StepAngle(b))
            return;

        if (IsRegular(b))
        {
            if (_wordLength == 0)
            {
                StartToken(isFileValue: b is >= (byte)'0' and <= (byte)'9'); // "/F 12 0 R"
                _wordIsName = false;
            }
            if (_wordLength < _word.Length)
                _word[_wordLength] = b;
            _wordLength++;
            return;
        }

        if (_wordLength > 0)
        {
            var word = _word.AsSpan(0, Math.Min(_wordLength, _word.Length));
            bool isKeyword = !_wordIsName && _wordLength <= _word.Length;
            _wordLength = 0;
            if (isKeyword && word.SequenceEqual("stream"u8) && _wordFollowsDictionary && IsWhiteSpace(b) && !_insideObjectStream)
            {
                EndObject();
                EnterStreamBody();
                return;
            }
            if (isKeyword && word.SequenceEqual("obj"u8))
            {
                _values -= Math.Min(_numbers, 2); // "5 0 obj" after an object without "endobj"
                EndObject();
                StartObject(isOpen: true);
            }
            else if (_inObject && !_wordIsName)
            {
                CountWord(word);
            }
        }

        switch (b)
        {
            case (byte)'%':
                _lexeme = Lexeme.Comment;
                break;
            case (byte)'(':
                StartToken(isFileValue: true);
                CountValue();
                _lexeme = Lexeme.String;
                _parentheses = 1;
                break;
            case (byte)'<' or (byte)'>':
                _pendingAngle = b;
                break;
            default:
                if (!IsWhiteSpace(b))
                    StartToken(isFileValue: false);
                if (b == '/')
                {
                    CountValue();
                    _wordLength = 1;
                    _wordIsName = true; // a name is a token, but never a keyword
                }
                else if (b == '[')
                {
                    CountValue();
                    if (_dictionaryDepth == 0)
                        _arrayDepth++;
                }
                else if (b == ']' && _dictionaryDepth == 0 && _arrayDepth > 0)
                {
                    _arrayDepth--;
                }
                break;
        }
    }

    /// <summary>Decides what a '&lt;' or '&gt;' was, now that the next byte is known. True when the byte is used up.</summary>
    private bool StepAngle(byte b)
    {
        byte angle = _pendingAngle;
        _pendingAngle = 0;
        if (angle == '<')
        {
            StartToken(isFileValue: true);
            CountValue();
            if (b == '<')
                _dictionaryDepth++;
            else if (b != '>')
                _lexeme = Lexeme.HexString;
            return true;
        }

        StartToken(isFileValue: false);
        if (b != '>')
            return false;
        _dictionaryDepth = Math.Max(0, _dictionaryDepth - 1);
        _lastTokenClosedDictionary = true;
        return true;
    }

    /// <summary>
    /// Notes that a new token begins. A string, dictionary or reference after <c>/F</c> names a file; another name
    /// (<c>/F /FlateDecode</c>, <c>/Name /F /Type</c>) does not.
    /// </summary>
    private void StartToken(bool isFileValue)
    {
        _externalData |= _fileKey && isFileValue;
        _fileKey = false;
        _wordFollowsDictionary = _lastTokenClosedDictionary;
        _lastTokenClosedDictionary = false;
    }

    private void StartObject(bool isOpen)
    {
        _dictionaryDepth = 0;
        _externalData = false;
        _fileKey = false;
        _lastTokenClosedDictionary = false;
        _inObject = isOpen;
        _values = 0;
        _numbers = 0;
        _arrayDepth = 0;
    }

    /// <summary>Counts a value that begins here, unless it is inside a dictionary or an array.</summary>
    private void CountValue()
    {
        _numbers = 0;
        if (_dictionaryDepth == 0 && _arrayDepth == 0)
            _values++;
    }

    private void CountWord(ReadOnlySpan<byte> word)
    {
        if (word.SequenceEqual("endobj"u8) || word.SequenceEqual("xref"u8) || word.SequenceEqual("trailer"u8) || word.SequenceEqual("startxref"u8))
        {
            EndObject();
        }
        else if (_dictionaryDepth == 0 && _arrayDepth == 0)
        {
            if (_numbers >= 2 && word.SequenceEqual("R"u8))
            {
                _values--;
                _numbers = 0;
                return;
            }
            _values++;
            _numbers = word.IndexOfAnyExcept("0123456789"u8) < 0 ? _numbers + 1 : 0;
        }
    }

    /// <summary>Judges the values of the object that ends here.</summary>
    private void EndObject()
    {
        if (_inObject && (_values > 1 || _dictionaryDepth > 0 || _arrayDepth > 0))
            Threat ??= AmbiguousObjectMessage;
        _inObject = false;
    }

    internal const string AmbiguousObjectMessage = "PDF object that programs can read in different ways detected.";

    // ----- stream bodies -----

    private void EnterStreamBody()
    {
        if (_externalData)
            Threat ??= "Stream data stored in an external file (/F) detected.";
        _inStreamBody = true;
        _carried = 0;
        StartObject(isOpen: false);
    }

    /// <param name="last">The last byte of the end marker, which tells "endstream" from the header of the next object.</param>
    private void LeaveStreamBody(byte last)
    {
        _inStreamBody = false;
        _lastFourBytes = 0;
        _nameState = NameState.None;
        _lexeme = Lexeme.Normal;
        _pendingAngle = 0;
        _wordLength = 0;
        StartObject(isOpen: last == 'j');
    }

    /// <summary>Skips to the end of the body with vectorised searches and returns what follows it.</summary>
    private ReadOnlySpan<byte> SkipStreamBody(ReadOnlySpan<byte> data)
    {
        // A marker that straddles the previous chunk ends within the first few bytes of this one.
        if (_carried > 0)
        {
            Span<byte> seam = stackalloc byte[CarryLength * 2];
            int head = Math.Min(data.Length, CarryLength);
            _carry.AsSpan(0, _carried).CopyTo(seam);
            data[..head].CopyTo(seam[_carried..]);
            int seamEnd = FindBodyEnd(seam[..(_carried + head)]);
            if (seamEnd >= _carried)
            {
                LeaveStreamBody(seam[seamEnd - 1]);
                return data[(seamEnd - _carried)..];
            }
        }

        int end = FindBodyEnd(data);
        if (end >= 0)
        {
            LeaveStreamBody(data[end - 1]);
            return data[end..];
        }

        // Keep the last bytes of (carry + data).
        if (data.Length >= CarryLength)
        {
            data[^CarryLength..].CopyTo(_carry);
            _carried = CarryLength;
        }
        else
        {
            int keep = Math.Min(_carried, CarryLength - data.Length);
            _carry.AsSpan(_carried - keep, keep).CopyTo(_carry);
            data.CopyTo(_carry.AsSpan(keep));
            _carried = keep + data.Length;
        }
        return default;
    }

    /// <summary>
    /// Index just past the first <c>endstream</c> or object header, or -1. The searched part doubles until it holds
    /// an end, so the cost follows the distance to that end. Searching the whole chunk every time would let a file
    /// made of thousands of tiny unterminated streams cost thousands of full-chunk searches.
    /// </summary>
    private static int FindBodyEnd(ReadOnlySpan<byte> body)
    {
        for (long size = 256; ; size *= 2)
        {
            bool whole = size >= body.Length;
            var part = whole ? body : body[..(int)size];
            int endStream = part.IndexOf("endstream"u8);
            int header = FindObjectHeader(body, endStream < 0 ? part.Length : endStream);
            if (header >= 0)
                return header;
            if (endStream >= 0)
                return endStream + "endstream".Length;
            if (whole)
                return -1;
        }
    }

    /// <summary>
    /// Index just past the first <c>obj</c> that starts before <paramref name="limit"/> and is a word of its own, as
    /// in "12 0 obj" (not "endobj"), or -1. The byte after it must be present: without it, "obj" could be the start
    /// of a longer word, and the answer would depend on where the file was split into chunks.
    /// </summary>
    private static int FindObjectHeader(ReadOnlySpan<byte> body, int limit)
    {
        int searchEnd = Math.Min(body.Length, limit + 2); // room for a match that starts just before the limit
        int from = 0;
        while (true)
        {
            int found = body[from..searchEnd].IndexOf("obj"u8);
            if (found < 0)
                return -1;

            int start = from + found;
            int end = start + 3;
            bool startsWord = start > 0 && (!IsRegular(body[start - 1]) || body[start - 1] is >= (byte)'0' and <= (byte)'9');
            bool endsWord = end < body.Length && !IsRegular(body[end]);
            if (startsWord && endsWord)
                return end;
            from = end;
        }
    }

    // ISO 32000-1 §7.2.2: everything that is neither white space nor a delimiter is "regular".
    private static bool IsRegular(byte b) => !PdfSyntax.IsWhiteSpace(b) && !PdfSyntax.IsDelimiter(b);

    private static bool IsWhiteSpace(byte b) => PdfSyntax.IsWhiteSpace(b);

    private static int? HexValue(byte b) => b switch
    {
        >= (byte)'0' and <= (byte)'9' => b - '0',
        >= (byte)'a' and <= (byte)'f' => b - 'a' + 10,
        >= (byte)'A' and <= (byte)'F' => b - 'A' + 10,
        _ => null,
    };
}
