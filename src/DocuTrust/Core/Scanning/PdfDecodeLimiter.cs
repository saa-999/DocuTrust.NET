using System.Buffers;
using System.IO.Compression;
using System.Runtime.InteropServices;
using UglyToad.PdfPig.Filters;
using UglyToad.PdfPig.Tokens;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// PdfPig filter provider that measures how large every stream would decode to <em>before</em> PdfPig decodes it,
/// and refuses streams that exceed the per-stream limit, the per-document budget or the compression ratio limit
/// (decompression bomb protection for object streams, cross-reference streams, content streams, fonts and chained
/// filters). PdfPig's own filters return the whole decoded buffer, so checking afterwards would be too late.
/// </summary>
/// <remarks>
/// The first violation is remembered in <see cref="Violation"/>: PdfPig's lenient parser can swallow the exception
/// and carry on without the stream, so the scanner must check it after every PdfPig call and fail closed.
/// One instance per scan; not thread-safe (a scan parses on one thread).
/// </remarks>
internal sealed class PdfDecodeLimiter : IFilterProvider
{
    private readonly IFilterProvider _inner;
    private readonly PdfScanLimits _limits;
    private readonly bool _hideTrees;
    private long _decodedTotal;
    private long _declaredObjects;

    /// <param name="limits">The limits of this scan.</param>
    /// <param name="hideTrees">
    /// Hides <c>/Kids</c> in decoded object streams, as <see cref="PdfPreflight"/> does for the rest of the file.
    /// </param>
    public PdfDecodeLimiter(PdfScanLimits limits, bool hideTrees = false) : this(DefaultFilterProvider.Instance, limits, hideTrees)
    {
    }

    internal PdfDecodeLimiter(IFilterProvider inner, PdfScanLimits limits, bool hideTrees = false)
    {
        _inner = inner;
        _limits = limits;
        _hideTrees = hideTrees;
    }

    /// <summary>The first limit that was exceeded, or null.</summary>
    public string? Violation { get; private set; }

    // PdfPig comes here for cross-reference streams, with or without a filter...
    public IReadOnlyList<IFilter> GetFilters(DictionaryToken dictionary)
    {
        CheckCrossReferences(dictionary);
        return Wrap(_inner.GetFilters(dictionary), hideTrees: false);
    }

    // ...and here for the object streams that have one.
    public IReadOnlyList<IFilter> GetNamedFilters(IReadOnlyList<NameToken> names) => Wrap(_inner.GetNamedFilters(names), _hideTrees);

    public IReadOnlyList<IFilter> GetAllFilters() => Wrap(_inner.GetAllFilters(), hideTrees: false);

    private IReadOnlyList<IFilter> Wrap(IReadOnlyList<IFilter> filters, bool hideTrees)
    {
        var wrapped = new IFilter[filters.Count];
        for (int i = 0; i < filters.Count; i++)
            wrapped[i] = filters[i] is LimitedFilter ? filters[i] : new LimitedFilter(filters[i], this, hideTrees && i == filters.Count - 1);
        return wrapped;
    }

    /// <summary>
    /// Refuses field widths and object counts that no real cross-reference stream has. PdfPig reserves one row on the
    /// stack without looking at the sign of its length, which ends the process when the length is negative, and it
    /// makes a list of every declared object number before it looks at the data.
    /// </summary>
    private void CheckCrossReferences(DictionaryToken dictionary)
    {
        if (!dictionary.TryGet(NameToken.W, out IToken? widthsToken) || widthsToken is not ArrayToken widths)
            return;

        foreach (var width in widths.Data)
            if (width is NumericToken number && number.Data is not (>= 0 and <= MaxFieldWidth))
                throw Fail("PDF cross-reference stream has invalid field widths.");

        if (dictionary.TryGet(NameToken.Index, out IToken? indexToken) && indexToken is ArrayToken index)
        {
            for (int i = 1; i < index.Length; i += 2)
                Declare(index[i]);
        }
        else if (dictionary.TryGet(NameToken.Size, out IToken? size))
        {
            Declare(size);
        }

        void Declare(IToken count)
        {
            if (count is NumericToken number)
                _declaredObjects += (long)Math.Clamp(number.Data, 0, MaxDeclaredObjects + 1);
            if (_declaredObjects > MaxDeclaredObjects)
                throw Fail("PDF cross-reference stream declares too many objects.");
        }
    }

    private const int MaxFieldWidth = 8;

    /// <summary>All cross-reference streams together. PdfPig needs 8 bytes for each.</summary>
    private const long MaxDeclaredObjects = 5_000_000;

    /// <summary>Throws (and records the violation) when decoding <paramref name="filter"/> would exceed a limit.</summary>
    private void CheckBeforeDecode(IFilter filter, ReadOnlyMemory<byte> input)
    {
        if (Violation != null)
            throw new ScanLimitExceededException(Violation);

        long cap = Math.Min(_limits.MaxStreamBytes, _limits.MaxTotalDecodedBytes - _decodedTotal) + 1;
        long decoded = filter switch
        {
            FlateFilter => Math.Max(InflatedLength(input, skipHeader: true, cap), InflatedLength(input, skipHeader: false, cap)),
            LzwFilter => Math.Max(LzwLength(input.Span, earlyChange: 1, cap), LzwLength(input.Span, earlyChange: 0, cap)),
            RunLengthFilter => RunLengthLength(input.Span, cap),
            AsciiHexDecodeFilter => input.Length / 2 + 1,
            Ascii85Filter => 4L * input.Length,
            // Bitmap codecs allocate from attacker-controlled dimensions and are never needed to scan for threats
            // or extract text, so a request to run one is refused.
            CcittFaxDecodeFilter or Jbig2DecodeFilter => throw Fail("PDF stream uses a bitmap codec that is not decoded during scanning."),
            _ => input.Length,
        };

        if (decoded > _limits.MaxStreamBytes)
            throw Fail("A PDF stream exceeds the decompressed size limit (decompression bomb protection).");

        if (decoded > _limits.CompressionRatioThresholdBytes && decoded > (long)_limits.MaxCompressionRatio * Math.Max(1, input.Length))
            throw Fail("A PDF stream exceeds the maximum compression ratio (decompression bomb protection).");

        _decodedTotal += decoded;
        if (_decodedTotal > _limits.MaxTotalDecodedBytes)
            throw Fail("PDF exceeds the total decompressed size budget (decompression bomb protection).");
    }

    private ScanLimitExceededException Fail(string message)
    {
        Violation ??= message;
        return new ScanLimitExceededException(Violation);
    }

    /// <summary>
    /// Counts the inflated length (up to <paramref name="cap"/>) without keeping the output. PdfPig skips the
    /// two-byte zlib header; both framings are measured and the larger count is used. Corrupt data counts what was
    /// inflated before the error, which is all a decoder could produce.
    /// </summary>
    private static long InflatedLength(ReadOnlyMemory<byte> input, bool skipHeader, long cap)
    {
        int offset = skipHeader ? Math.Min(2, input.Length) : 0;
        var segment = MemoryMarshal.TryGetArray(input, out var array) ? array : new ArraySegment<byte>(input.ToArray());
        var buffer = ArrayPool<byte>.Shared.Rent(81920);
        long total = 0;
        try
        {
            using var source = new MemoryStream(segment.Array!, segment.Offset + offset, segment.Count - offset, writable: false);
            using var inflater = new DeflateStream(source, CompressionMode.Decompress);
            int read;
            while (total < cap && (read = inflater.Read(buffer, 0, buffer.Length)) > 0)
                total += read;
        }
        catch (InvalidDataException)
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
        return total;
    }

    /// <summary>Counts the LZW-decoded length (ISO 32000-1 §7.4.4) from code lengths only, up to <paramref name="cap"/>.</summary>
    private static long LzwLength(ReadOnlySpan<byte> input, int earlyChange, long cap)
    {
        const int ClearTable = 256, EndOfData = 257, MaxCodes = 4096;
        var lengths = new int[MaxCodes];
        for (int i = 0; i < 256; i++)
            lengths[i] = 1;

        int next = 258, codeBits = 9, previous = -1, bitCount = 0, position = 0;
        long bitBuffer = 0, total = 0;

        while (total < cap)
        {
            while (bitCount < codeBits && position < input.Length)
            {
                bitBuffer = (bitBuffer << 8) | input[position++];
                bitCount += 8;
            }
            if (bitCount < codeBits)
                break;

            int code = (int)((bitBuffer >> (bitCount - codeBits)) & ((1 << codeBits) - 1));
            bitCount -= codeBits;

            if (code == ClearTable)
            {
                next = 258;
                codeBits = 9;
                previous = -1;
                continue;
            }
            if (code == EndOfData)
                break;

            int length;
            if (previous < 0)
            {
                if (code > 255)
                    break;
                length = 1;
            }
            else
            {
                if (code < next)
                    length = lengths[code];
                else if (code == next)
                    length = lengths[previous] + 1;
                else
                    break;

                if (next < MaxCodes)
                    lengths[next++] = lengths[previous] + 1;
            }

            total += length;
            previous = code;
            if (next + earlyChange >= (1 << codeBits) && codeBits < 12)
                codeBits++;
        }
        return total;
    }

    /// <summary>Counts the RunLengthDecode output (ISO 32000-1 §7.4.5) up to <paramref name="cap"/>.</summary>
    private static long RunLengthLength(ReadOnlySpan<byte> input, long cap)
    {
        long total = 0;
        int i = 0;
        while (i < input.Length && total < cap)
        {
            int length = input[i++];
            if (length == 128)
                break;
            if (length < 128)
            {
                total += length + 1;
                i += length + 1;
            }
            else
            {
                total += 257 - length;
                i++;
            }
        }
        return total;
    }

    private sealed class LimitedFilter : IFilter
    {
        private readonly IFilter _inner;
        private readonly PdfDecodeLimiter _limiter;
        private readonly bool _hideTrees;

        public LimitedFilter(IFilter inner, PdfDecodeLimiter limiter, bool hideTrees)
        {
            _inner = inner;
            _limiter = limiter;
            _hideTrees = hideTrees;
        }

        public bool IsSupported => _inner.IsSupported;

        public Memory<byte> Decode(Memory<byte> input, DictionaryToken streamDictionary, IFilterProvider filterProvider, int filterIndex)
        {
            _limiter.CheckBeforeDecode(_inner, input);
            var decoded = _inner.Decode(input, streamDictionary, filterProvider, filterIndex);
            if (_hideTrees && !PdfPreflight.HideKids(decoded.Span))
                throw _limiter.Fail(PdfPreflight.ReservedNameMessage);
            return decoded;
        }
    }
}
