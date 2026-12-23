using DocuTrust.Core.Constants;

namespace DocuTrust.Core.Models;

/// <summary>
/// Limits for content scanning. A file that goes over one of them is reported as not clean.
/// </summary>
/// <remarks>
/// The defaults suit ordinary documents. Lower them when your application only expects small files: a lower limit
/// means less memory and processor time for a hostile file. Values are read once, when the scanner is created.
/// </remarks>
/// <example>
/// <code>
/// builder.Services.AddDocuTrust(options =>
/// {
///     options.MaxFileSizeBytes = 10 * 1024 * 1024;
///     options.ScanTimeout = TimeSpan.FromSeconds(20);
/// });
/// </code>
/// </example>
public sealed class DocuTrustScanOptions
{
    private static readonly TimeSpan MaxScanTimeout = TimeSpan.FromDays(1);

    private long _maxFileSizeBytes = FileSize.MaxFileSizeBytes;
    private long _maxDecompressedBytes = FileSize.MaxTotalUncompressedBytes;
    private TimeSpan _scanTimeout = FileSize.DefaultScanTimeout;

    /// <summary>
    /// The largest file that is scanned. The default is 100 MB, and the highest value is 150 MB. Office files stay
    /// limited to 100 MB whatever this value is.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not between 1 byte and 150 MB.</exception>
    public long MaxFileSizeBytes
    {
        get => _maxFileSizeBytes;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(value);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, FileSize.MaxPdfSizeBytes);
            _maxFileSizeBytes = value;
        }
    }

    /// <summary>
    /// The most data that may be decompressed from one file, counting files embedded in it. The default is 256 MB.
    /// This is the protection against decompression bombs. One part of an Office file stays limited to 20 MB and one
    /// PDF stream to 64 MB whatever this value is.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is zero or negative.</exception>
    public long MaxDecompressedBytes
    {
        get => _maxDecompressedBytes;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(value);
            _maxDecompressedBytes = value;
        }
    }

    /// <summary>The most time one scan may take. The default is 2 minutes.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not positive, or is longer than a day.</exception>
    public TimeSpan ScanTimeout
    {
        get => _scanTimeout;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, TimeSpan.Zero);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxScanTimeout);
            _scanTimeout = value;
        }
    }
}
