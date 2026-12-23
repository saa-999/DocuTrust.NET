using System.Globalization;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Tokenization.Scanner;
using UglyToad.PdfPig.Tokens;

namespace DocuTrust.Core.Scanning;

/// <summary>One byte that PdfPig is shown instead of the one in the file.</summary>
internal readonly record struct BytePatch(long Position, byte Value);

/// <summary>
/// Finds what would make PdfPig recurse without end while it opens a file. A stack overflow cannot be caught: it ends
/// the whole process, so these places have to be known before the parser starts.
/// </summary>
/// <remarks>
/// <para><b>Trees.</b> Opening a document makes PdfPig expand the page tree and the tree of named destinations by
/// recursion, and a node may list itself among its <c>/Kids</c>. A scan needs neither tree, so every <c>/Kids</c> is
/// hidden from PdfPig (see <see cref="KidsPatches"/>) and <see cref="PdfTreeCheck"/> walks the trees without
/// recursion. A longer name that starts with <c>/Kids</c> is changed too, which has no effect on the scan.</para>
/// <para><b>References to references.</b> An object may consist of nothing but a reference to another object, and
/// two of those may point at each other. They are shown to PdfPig as a name that <see cref="PdfObjectResolver"/>
/// turns back into the reference (see <see cref="ReferencePatches"/>).</para>
/// <para><b>Object streams.</b> <see cref="PdfDecodeLimiter"/> hides <c>/Kids</c> in their decoded content, but it
/// only sees streams that have a filter. The others are listed in <see cref="PlainObjectStreams"/>, because
/// <see cref="PdfParserStream"/> leaves the data of streams alone otherwise.</para>
/// <para>PdfPig 0.1.17 is expected to fix the recursion itself.</para>
/// </remarks>
internal sealed class PdfPreflight
{
    /// <summary>What <c>/Kids</c> is called in a document whose trees are hidden.</summary>
    public static readonly NameToken HiddenKids = NameToken.Create("Kid" + (char)PdfNameMatcher.HiddenLetter);

    internal const string ReservedNameMessage = "PDF uses a reserved object name.";

    private const string LimitMessage = "PDF object graph exceeds the inspection limits.";
    private const string ObjectStreamMessage = "PDF object stream is described in an unusual way: its objects cannot be checked safely.";
    private const string ReferenceMessage = "PDF object refers to another object in a malformed way.";

    private const int MaxPatches = 1_000_000;
    private const int MaxDoubts = 200_000;

    /// <summary>Bytes needed after a match to decide the ordinary cases without going back to the file.</summary>
    private const int Lookahead = 64;

    private const int DictionaryWindow = 4096;

    private readonly List<BytePatch> _kids = [];
    private readonly List<BytePatch> _references = [];

    // Places that need a second look, with random access to the file.
    private readonly List<long> _objectBodies = [];
    private readonly List<long> _firstValues = [];

    private readonly HashSet<long> _plainObjectStreams = [];
    private bool _mayBeEncrypted;

    private readonly int _maxObjects;
    private PdfNameMatcher _name;
    private int _previousThree; // the last three bytes of the previous window

    /// <param name="maxObjects">The most objects that one object stream may declare.</param>
    public PdfPreflight(int maxObjects) => _maxObjects = maxObjects;

    /// <summary>Why the file must not reach the parser, or null.</summary>
    public string? Problem { get; private set; }

    /// <summary>Hides every <c>/Kids</c> that is written plainly in the file.</summary>
    public IReadOnlyList<BytePatch> KidsPatches => _kids;

    /// <summary>Turns objects that are only a reference into a name.</summary>
    public IReadOnlyList<BytePatch> ReferencePatches => _references;

    /// <summary>Where the data of object streams without a filter starts.</summary>
    public IReadOnlySet<long> PlainObjectStreams => _plainObjectStreams;

    /// <summary>Takes the next part of the file. Parts must arrive in order and without gaps.</summary>
    public void Feed(ReadOnlySpan<byte> window, long offset)
    {
        FindNames(window, offset);
        FindObjects(window, offset);
    }

    /// <summary>Settles the open cases. <paramref name="file"/> is the same file, with random access.</summary>
    public void Complete(Stream file, CancellationToken token)
    {
        if (Problem != null || (_objectBodies.Count == 0 && _firstValues.Count == 0))
            return;

        using var reader = new PdfParserStream(file, [], token);
        Span<byte> window = stackalloc byte[Lookahead];
        long tokenized = 0;
        foreach (long position in _objectBodies)
        {
            int read = reader.ReadAt(position, window);
            if (!TryClassify(window[..read], position, endOfFile: read < window.Length)
                && IsReference(reader, position, ref tokenized))
                Problem = ReferenceMessage;

            // Overlapping, never-ending objects would make this quadratic; real files stay far below the file size.
            if (tokenized > file.Length + (16L << 20))
                Problem ??= LimitMessage;
            if (Problem != null)
                return;
        }
        _references.Sort((a, b) => a.Position.CompareTo(b.Position));

        long checkedUntil = 0;
        foreach (long position in _firstValues)
        {
            if (position < checkedUntil)
                continue; // a second /First in the same dictionary
            int read = reader.ReadAt(position, window);
            if (MayBeNumber(window[..read]))
                Problem = CheckObjectStream(reader, position, out checkedUntil);
            if (Problem != null)
                return;
        }
    }

    /// <summary>Hides <c>/Kids</c> in the decoded content of an object stream. False: the hidden name is already in use.</summary>
    public static bool HideKids(Span<byte> objects)
    {
        var name = default(PdfNameMatcher);
        for (int i = 0; i < objects.Length; i++)
        {
            if (!name.IsActive)
            {
                int next = objects[i..].IndexOf((byte)'/');
                if (next < 0)
                    return true;
                i += next;
            }
            switch (name.Step(objects[i], i))
            {
                case PdfNameMatcher.Match.HiddenKids:
                    return false;
                case PdfNameMatcher.Match.Kids when name.EscapePosition < 0:
                    objects[i] = PdfNameMatcher.HiddenLetter;
                    break;
                case PdfNameMatcher.Match.Kids:
                    objects[(int)name.EscapePosition] = (byte)'0';
                    objects[i] = (byte)'1';
                    break;
            }
        }
        return true;
    }

    /// <summary>Reads back what <see cref="ReferencePatches"/> made of "12 0 R": the name <c>/12~0</c>.</summary>
    public static bool TryReadHiddenReference(NameToken name, out IndirectReference reference)
    {
        reference = default;
        int separator = name.Data.IndexOf('~');
        if (separator <= 0
            || !long.TryParse(name.Data.AsSpan(0, separator), NumberStyles.None, CultureInfo.InvariantCulture, out long number)
            || !int.TryParse(name.Data.AsSpan(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int generation))
            return false;
        reference = new IndirectReference(number, generation);
        return true;
    }

    // ----- names -----

    private void FindNames(ReadOnlySpan<byte> window, long offset)
    {
        for (int i = 0; i < window.Length && Problem == null; i++)
        {
            if (!_name.IsActive)
            {
                int next = window[i..].IndexOf((byte)'/');
                if (next < 0)
                    return;
                i += next;
            }
            switch (_name.Step(window[i], offset + i))
            {
                case PdfNameMatcher.Match.HiddenKids:
                    Problem = ReservedNameMessage;
                    break;
                case PdfNameMatcher.Match.Kids when _name.EscapePosition < 0:
                    Patch(_kids, _name.LetterPosition, PdfNameMatcher.HiddenLetter);
                    break;
                case PdfNameMatcher.Match.Kids:
                    Patch(_kids, _name.EscapePosition, (byte)'0');
                    Patch(_kids, _name.LetterPosition, (byte)'1');
                    break;
                case PdfNameMatcher.Match.Encrypt:
                    _mayBeEncrypted = true;
                    break;
                case PdfNameMatcher.Match.First when MayBeNumber(window[i..]):
                    Doubt(_firstValues, offset + i);
                    break;
            }
        }
    }

    /// <summary>
    /// False when the value of <c>/First</c> is certainly not a number: bookmarks have a reference here, and only
    /// object streams have a number.
    /// </summary>
    private static bool MayBeNumber(ReadOnlySpan<byte> value)
    {
        value = PdfSyntax.SkipWhiteSpace(value);
        if (value.IsEmpty)
            return true;
        if (value[0] is (byte)'<' or (byte)'[' or (byte)'/' or (byte)'(' || char.IsAsciiLetter((char)value[0]))
            return false;
        return !PdfSyntax.TryReadReference(value, out _, out _, out _);
    }

    // ----- objects -----

    private void FindObjects(ReadOnlySpan<byte> window, long offset)
    {
        // "obj" split between two windows: at most two of its bytes are in the previous one.
        Span<byte> seam = [(byte)(_previousThree >> 16), (byte)(_previousThree >> 8), (byte)_previousThree, 0, 0];
        int borrowed = Math.Min(2, window.Length);
        window[..borrowed].CopyTo(seam[3..]);
        for (int start = 1; start <= borrowed && offset > 0; start++)
        {
            // start 1 and 2 leave the last one or two letters in the new window
            if (start + 3 <= 3 + borrowed && seam.Slice(start, 3).SequenceEqual("obj"u8) && StartsWord(seam[start - 1]))
                Doubt(_objectBodies, offset - 3 + start + 3);
        }
        foreach (byte b in window.Length > 3 ? window[^3..] : window)
            _previousThree = ((_previousThree << 8) | b) & 0xFFFFFF;

        int from = 0;
        while (Problem == null)
        {
            int found = window[from..].IndexOf("obj"u8);
            if (found < 0)
                return;
            int start = from + found;
            from = start + 3;
            byte before = start > 0 ? window[start - 1] : seam[2];
            if (StartsWord(before) && !TryClassify(window[from..], offset + from, endOfFile: false))
                Doubt(_objectBodies, offset + from);
        }
    }

    // "endobj" is the common other case. A number may touch the word: "12 0obj", or even "12 0eobj".
    private static bool StartsWord(byte before) => !char.IsAsciiLetter((char)before) || before is (byte)'e' or (byte)'E';

    /// <summary>
    /// Decides the ordinary forms of an object from its first bytes, given what follows "obj". An object that is only
    /// a reference is recorded. False: undecided.
    /// </summary>
    private bool TryClassify(ReadOnlySpan<byte> body, long position, bool endOfFile)
    {
        if (body.IsEmpty)
            return endOfFile;
        if (!PdfSyntax.IsWhiteSpace(body[0]) && !PdfSyntax.IsDelimiter(body[0]))
            return true; // a longer word, not "obj"

        var value = PdfSyntax.SkipWhiteSpace(body);
        if (value.Length < 2)
            return false;
        if (value[0] is (byte)'[' or (byte)'/' or (byte)'(' || value.StartsWith("<<"u8))
            return true;
        if (value[0] != 'R' && char.IsAsciiLetter((char)value[0]))
            return true;

        if (PdfSyntax.TryReadReference(value, out int number, out int generationStart, out int length))
        {
            ShowAsName(value[..length], number, generationStart, position + body.Length - value.Length);
            return true;
        }

        // A plain number, as used for stream lengths.
        int digits = PdfSyntax.CountDigits(value);
        return digits > 0 && PdfSyntax.SkipWhiteSpace(value[digits..]).StartsWith("endobj"u8);
    }

    /// <summary>Rewrites "12 0 R" to "/12~0 ", which is never longer.</summary>
    private void ShowAsName(ReadOnlySpan<byte> reference, int numberLength, int generationStart, long position)
    {
        int generationLength = PdfSyntax.CountDigits(reference[generationStart..]);
        Patch(_references, position, (byte)'/');
        for (int i = 0; i < numberLength; i++)
            Patch(_references, position + 1 + i, reference[i]);
        Patch(_references, position + 1 + numberLength, (byte)'~');
        for (int i = 0; i < generationLength; i++)
            Patch(_references, position + 2 + numberLength + i, reference[generationStart + i]);
        for (int i = 2 + numberLength + generationLength; i < reference.Length; i++)
            Patch(_references, position + i, (byte)' ');
    }

    /// <summary>
    /// Asks PdfPig's own tokenizer about an unusual object. PdfPig takes "number number R" for a reference; a broken
    /// object just before can supply the first one or two of the three.
    /// </summary>
    private static bool IsReference(PdfParserStream file, long position, ref long tokenized)
    {
        var input = new StreamInputBytes(file, shouldDispose: false);
        input.Seek(position);
        var scanner = new CoreTokenScanner(input, true, new StackDepthGuard(256), useLenientParsing: true);
        try
        {
            for (int tokens = 0; tokens < 3 && scanner.MoveNext();)
            {
                if (scanner.CurrentToken is CommentToken)
                    continue;
                if (ReferenceEquals(scanner.CurrentToken, OperatorToken.R))
                    return true;
                if (scanner.CurrentToken is not NumericToken)
                    return false;
                tokens++;
            }
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException && file.ReadFailure == null && file.Violation == null)
        {
            return false; // PdfPig fails on this object in the same way, long before it could follow a reference
        }
        finally
        {
            tokenized += Math.Max(0, input.CurrentOffset - position);
        }
    }

    // ----- object streams -----

    /// <summary>
    /// Checks the object stream whose <c>/First</c> has its number at <paramref name="position"/>, and records it when
    /// it has no filter. The dictionary has to be written in the plainest way, because a comment or a string could
    /// hide a second dictionary from this check.
    /// </summary>
    /// <returns>Why the file must not reach the parser, or null.</returns>
    private string? CheckObjectStream(PdfParserStream file, long position, out long dictionaryEnd)
    {
        dictionaryEnd = 0;
        var buffer = new byte[2 * DictionaryWindow];
        long start = Math.Max(0, position - DictionaryWindow);
        var window = buffer.AsSpan(0, file.ReadAt(start, buffer));
        int value = (int)(position - start);

        int body = value;
        do
        {
            body = window[..body].LastIndexOf("obj"u8);
            if (body < 0)
                return ObjectStreamMessage;
        }
        while (body > 0 && !StartsWord(window[body - 1]));

        // The object header itself may be part of a comment.
        int line = window[..body].LastIndexOfAny((byte)'\r', (byte)'\n') + 1;
        if (window[line..body].Contains((byte)'%'))
            return ObjectStreamMessage;

        body += 3;
        if (!PdfSyntax.TryReadPlainDictionary(window[body..], value - body, out int length, out var filter, out long objects))
            return ObjectStreamMessage;
        dictionaryEnd = start + body + length;

        // PdfPig makes a list of this length, even when the stream ends long before.
        if (objects > _maxObjects)
            return LimitMessage;

        var rest = PdfSyntax.SkipWhiteSpace(window[(body + length)..]);
        if (filter == PdfFilterEntry.Named || rest.StartsWith("endobj"u8))
            return null;
        if (_mayBeEncrypted)
            return "PDF object stream of an encrypted file is not compressed: its objects cannot be checked safely.";

        // The line end decides where PdfPig starts to read the data.
        int lineEnd = rest.StartsWith("stream\r\n"u8) ? 2 : rest.StartsWith("stream\n"u8) ? 1 : 0;
        if (filter == PdfFilterEntry.Unclear || lineEnd == 0)
            return ObjectStreamMessage;
        _plainObjectStreams.Add(start + window.Length - rest.Length + "stream".Length + lineEnd);
        return null;
    }

    // ----- helpers -----

    private void Patch(List<BytePatch> patches, long position, byte value)
    {
        if (patches.Count >= MaxPatches)
            Problem ??= LimitMessage;
        else
            patches.Add(new BytePatch(position, value));
    }

    private void Doubt(List<long> places, long position)
    {
        if (places.Count >= MaxDoubts)
            Problem ??= LimitMessage;
        else
            places.Add(position);
    }
}
