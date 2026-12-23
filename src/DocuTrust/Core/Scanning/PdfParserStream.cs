using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// The file as PdfPig gets to see it. PdfPig cannot be cancelled and does not limit every recursion, but it does all
/// its reading through this stream, so this is where the scan's time limit and the depth of the stack are enforced.
/// </summary>
/// <remarks>
/// <para>PdfPig reads objects byte by byte and the data of streams in one piece. The patches apply to the first way
/// only, and to object streams that are neither compressed nor encrypted: changing any other data would make the scan
/// see something else than a PDF reader does.</para>
/// <para>PdfPig may swallow an exception and carry on. After the first failure every further use of the stream fails
/// too, and the scanner checks <see cref="Violation"/> after each call.</para>
/// </remarks>
internal sealed class PdfParserStream : Stream
{
    // PdfPig jumps from object to object, so a large buffer would mostly be filled for nothing.
    private const int BlockSize = 4096;

    private readonly Stream _file;
    private readonly BytePatch[] _patches;
    private readonly IReadOnlySet<long>? _plainObjectStreams;
    private readonly CancellationToken _token;
    private byte[]? _block;
    private long _blockStart;
    private int _blockLength;
    private long _position;

    /// <param name="file">The file; it stays open.</param>
    /// <param name="patches">Bytes to show differently, sorted by position.</param>
    /// <param name="token">Ends the scan.</param>
    /// <param name="plainObjectStreams">Where the data of object streams starts that has to be patched too.</param>
    public PdfParserStream(Stream file, BytePatch[] patches, CancellationToken token, IReadOnlySet<long>? plainObjectStreams = null)
    {
        _plainObjectStreams = plainObjectStreams;
        _file = file;
        _patches = patches;
        _token = token;
        Length = file.Length;
        _block = ArrayPool<byte>.Shared.Rent(BlockSize);
    }

    /// <summary>Set when the file made the parser recurse too deeply.</summary>
    public string? Violation { get; private set; }

    /// <summary>The exception thrown by the file itself, which says nothing about its content.</summary>
    public ExceptionDispatchInfo? ReadFailure { get; private set; }

    public override long Length { get; }

    public override long Position
    {
        get => _position;
        set
        {
            Guard();
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _position = value;
        }
    }

    public override int ReadByte()
    {
        long index = _position - _blockStart;
        if ((ulong)index >= (ulong)_blockLength)
        {
            if (_position >= Length)
                return -1;
            LoadBlock();
            index = _position - _blockStart;
            if (index >= _blockLength)
                return -1;
        }
        _position++;
        return _block![index];
    }

    public override int Read(Span<byte> buffer)
    {
        Guard();
        int read = ReadAt(_position, buffer);
        if (_plainObjectStreams?.Contains(_position) == true)
            Patch(buffer[..read], _position);
        _position += read;
        return read;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <summary>Fills the buffer with the bytes of the file, unpatched, and returns how many there were.</summary>
    public int ReadAt(long position, Span<byte> buffer)
    {
        Guard();
        try
        {
            _file.Position = position;
            int total = 0;
            while (total < buffer.Length)
            {
                int read = _file.Read(buffer[total..]);
                if (read == 0)
                    break;
                total += read;
            }
            return total;
        }
        catch (Exception ex)
        {
            ReadFailure ??= ExceptionDispatchInfo.Capture(ex);
            throw;
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => Position = origin switch
    {
        SeekOrigin.Begin => offset,
        SeekOrigin.Current => _position + offset,
        _ => Length + offset,
    };

    private void LoadBlock()
    {
        ObjectDisposedException.ThrowIf(_block is null, this);
        _blockLength = 0;
        long start = _position - _position % BlockSize;
        int length = ReadAt(start, _block.AsSpan(0, BlockSize));
        Patch(_block.AsSpan(0, length), start);
        _blockStart = start;
        _blockLength = length;
    }

    private void Patch(Span<byte> bytes, long start)
    {
        for (int i = FirstPatchFrom(start); i < _patches.Length && _patches[i].Position < start + bytes.Length; i++)
            bytes[(int)(_patches[i].Position - start)] = _patches[i].Value;
    }

    private int FirstPatchFrom(long position)
    {
        int low = 0, high = _patches.Length;
        while (low < high)
        {
            int middle = (int)(((uint)low + (uint)high) / 2);
            if (_patches[middle].Position < position)
                low = middle + 1;
            else
                high = middle;
        }
        return low;
    }

    private void Guard()
    {
        _token.ThrowIfCancellationRequested();
        ReadFailure?.Throw();
        // PdfPig reads a stream object to learn the length of another one, and that chain can be endless. Every step
        // of it moves the position, so it ends here, while an exception can still be thrown.
        if (Violation == null && !RuntimeHelpers.TryEnsureSufficientExecutionStack())
            Violation = "PDF objects refer to each other in an overly long chain.";
        if (Violation != null)
            throw new ScanLimitExceededException(Violation);
    }

    public override bool CanRead => true;

    public override bool CanSeek => true;

    public override bool CanWrite => false;

    public override void Flush()
    {
    }

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (_block is { } block)
        {
            _block = null;
            _blockLength = 0;
            ArrayPool<byte>.Shared.Return(block, clearArray: true); // it held file contents
        }
        base.Dispose(disposing);
    }
}
