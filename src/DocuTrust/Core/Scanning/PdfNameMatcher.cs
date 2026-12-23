namespace DocuTrust.Core.Scanning;

/// <summary>
/// Recognises the PDF names <c>/Kids</c>, <c>/First</c> and <c>/Encrypt</c>, one byte at a time. It decodes <c>#xx</c> escapes the way
/// PdfPig does, including its habit of ignoring extra <c>#</c> characters (<c>/#4#Bids</c> is <c>/Kids</c>): what
/// matters here is what PdfPig will see, not what the specification says.
/// </summary>
internal struct PdfNameMatcher
{
    /// <summary>
    /// Takes the place of the "s" when <c>/Kids</c> is hidden from PdfPig. The hidden name has the same length, so
    /// no offset moves, and no real file contains it.
    /// </summary>
    public const byte HiddenLetter = 0x01;

    private const string Kids = "Kids";
    private const string First = "First";
    private const string Encrypt = "Encrypt";

    private string? _target;
    private bool _active;
    private int _matched;
    private bool _escape;
    private int _hexCount;
    private byte _hexHigh;
    private long _hexHighPosition;

    internal enum Match : byte
    {
        None,

        /// <summary><c>/Kids</c>: the "s" is at <see cref="LetterPosition"/>.</summary>
        Kids,

        /// <summary>The name that stands for a hidden <c>/Kids</c>, already present in the file.</summary>
        HiddenKids,

        /// <summary>The byte just read ended the name <c>/First</c>.</summary>
        First,

        /// <summary>The byte just read ended the name <c>/Encrypt</c>.</summary>
        Encrypt,
    }

    /// <summary>True while a name that may still match is being read.</summary>
    public readonly bool IsActive => _active;

    /// <summary>Position of the "s" of <c>/Kids</c>, or of the second hexadecimal digit when it is escaped.</summary>
    public long LetterPosition { get; private set; }

    /// <summary>Position of the first hexadecimal digit of an escaped "s", or -1.</summary>
    public long EscapePosition { get; private set; }

    public Match Step(byte b, long position)
    {
        if (!_active)
        {
            if (b == '/')
                Start();
            return Match.None;
        }

        if (b == '#')
        {
            _escape = true;
            return Match.None;
        }

        if (_escape)
        {
            if (HexValue(b) is not { } digit)
            {
                // PdfPig keeps the "#" as part of the name, so it is none of the three.
                Stop(b);
                return Match.None;
            }
            if (_hexCount == 0)
            {
                _hexHigh = digit;
                _hexHighPosition = position;
                _hexCount = 1;
                return Match.None;
            }
            _escape = false;
            _hexCount = 0;
            return Accept((byte)(_hexHigh * 16 + digit), position, _hexHighPosition);
        }

        if (EndsName(b))
        {
            var match = _matched == 0 || _matched != _target!.Length ? Match.None
                : _target == First ? Match.First
                : _target == Encrypt ? Match.Encrypt
                : Match.None;
            Stop(b);
            return match;
        }

        return Accept(b, position, escapePosition: -1);
    }

    private Match Accept(byte letter, long position, long escapePosition)
    {
        if (_matched == 0)
            _target = letter == 'K' ? Kids : letter == 'F' ? First : Encrypt;

        if (_target == Kids && _matched == Kids.Length - 1 && letter is (byte)'s' or HiddenLetter)
        {
            _active = false;
            LetterPosition = position;
            EscapePosition = escapePosition;
            return letter == HiddenLetter ? Match.HiddenKids : Match.Kids;
        }

        if (_matched >= _target!.Length || _target[_matched] != letter)
            _active = false;
        else
            _matched++;
        return Match.None;
    }

    private void Start()
    {
        _active = true;
        _matched = 0;
        _escape = false;
        _hexCount = 0;
    }

    private void Stop(byte b)
    {
        _active = false;
        if (b == '/')
            Start(); // the delimiter that ends one name may start the next
    }

    // PdfPig's list: unlike in the specification, "%", "{" and "}" do not end a name.
    private static bool EndsName(byte b) => b is 0x00 or 0x09 or 0x0A or 0x0C or 0x0D or 0x20
        or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']' or (byte)'(' or (byte)')' or (byte)'/';

    private static byte? HexValue(byte b) => b switch
    {
        >= (byte)'0' and <= (byte)'9' => (byte)(b - '0'),
        >= (byte)'a' and <= (byte)'f' => (byte)(b - 'a' + 10),
        >= (byte)'A' and <= (byte)'F' => (byte)(b - 'A' + 10),
        _ => null,
    };
}
