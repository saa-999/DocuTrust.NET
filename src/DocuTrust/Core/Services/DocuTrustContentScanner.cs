using System.Buffers;
using Microsoft.AspNetCore.Http;
using DocuTrust.Core.Abstractions;
using DocuTrust.Core.Models;
using DocuTrust.Core.Scanning;
using DocuTrust.Exceptions;

namespace DocuTrust.Core.Services;

/// <summary>
/// The default <see cref="IDocuTrustContentScanner"/>.
/// </summary>
/// <remarks>
/// The class holds no per-request state, so one instance can serve all requests. Resolve it through
/// <see cref="DocuTrust.Extensions.DocuTrustExtensions.AddDocuTrust(Microsoft.Extensions.DependencyInjection.IServiceCollection)"/>
/// or create it directly.
/// </remarks>
/// <example>
/// <code>
/// IDocuTrustContentScanner scanner = new DocuTrustContentScanner();
/// var scan = await scanner.ScanAsync(stream);
/// </code>
/// </example>
public sealed class DocuTrustContentScanner : IDocuTrustContentScanner
{
    /// <summary>PDF readers accept a header anywhere in this many bytes at the start of a file.</summary>
    private const int PdfHeaderWindow = 1024;

    private readonly DocuTrustPdfScanner _pdf;
    private readonly DocuTrustOfficeScanner _office;
    private readonly long _maxFileSize;
    private readonly TimeSpan _timeout;

    /// <summary>Creates a scanner with the default limits.</summary>
    public DocuTrustContentScanner() : this(new DocuTrustScanOptions())
    {
    }

    /// <summary>Creates a scanner with limits of your own.</summary>
    /// <param name="options">The limits. Later changes to this object have no effect.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    public DocuTrustContentScanner(DocuTrustScanOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _maxFileSize = options.MaxFileSizeBytes;
        _timeout = options.ScanTimeout;
        _pdf = new DocuTrustPdfScanner(ArrayPool<byte>.Shared, new PdfScanLimits
        {
            MaxTotalDecodedBytes = options.MaxDecompressedBytes,
            ScanTimeout = options.ScanTimeout,
        });
        _office = new DocuTrustOfficeScanner(ArrayPool<byte>.Shared, new OfficeScanLimits
        {
            MaxTotalUncompressedBytes = options.MaxDecompressedBytes,
            ScanTimeout = options.ScanTimeout,
        });
    }

    /// <inheritdoc />
    public async Task<DocuTrustFileCheckResult> ScanAsync(IFormFile file, CancellationToken token = default)
    {
        if (file == null)
            throw new DocuTrustValidationException("Input file cannot be null.");
        token.ThrowIfCancellationRequested();

        try
        {
            return await ScanTimeLimit.RunAsync(_timeout, token, budget => ScanCoreAsync(file, budget)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or DocuTrustValidationException))
        {
            throw new DocuTrustValidationException("Content scan failed for the provided file.", ex);
        }
    }

    /// <inheritdoc />
    public async Task<DocuTrustFileCheckResult> ScanAsync(Stream stream, CancellationToken token = default)
    {
        if (stream == null)
            throw new DocuTrustValidationException("Input stream cannot be null.");
        token.ThrowIfCancellationRequested();
        if (!stream.CanSeek)
            return NotScanned("Content scanning requires a seekable stream.");

        long position = stream.Position;
        try
        {
            // FormFile hands out views of the stream; closing a view leaves the caller's stream open.
            return await ScanAsync(new FormFile(stream, 0, stream.Length, "file", "file"), token).ConfigureAwait(false);
        }
        finally
        {
            stream.Position = position;
        }
    }

    private async Task<DocuTrustFileCheckResult> ScanCoreAsync(IFormFile file, CancellationToken token)
    {
        var start = new byte[PdfHeaderWindow];
        using (var stream = file.OpenReadStream())
        {
            if (Math.Max(file.Length, stream.CanSeek ? stream.Length : 0) > _maxFileSize)
                return NotScanned("File exceeds security scan size limit.");
            int read = await stream.ReadAtLeastAsync(start, start.Length, throwOnEndOfStream: false, token).ConfigureAwait(false);
            start = start[..read];
        }

        int pdfHeader = start.AsSpan().IndexOf("%PDF-"u8);
        if (pdfHeader == 0)
            return await _pdf.ScanFileContentAsync(file, token).ConfigureAwait(false);
        if (!FileMagic.IsZip(start) && !FileMagic.IsCompoundFile(start))
            return NotScanned("Only PDF, Word, Excel and PowerPoint files can be scanned.");

        // A PDF reader would open this Office file as a PDF, with content that the Office scan does not look at.
        return pdfHeader > 0
            ? new DocuTrustFileCheckResult { IsClean = false, IsScanned = true, Message = "The file is an Office file and a PDF file at the same time." }
            : await _office.ScanFileContentAsync(file, token).ConfigureAwait(false);
    }

    private static DocuTrustFileCheckResult NotScanned(string message) => new() { IsClean = false, IsScanned = false, Message = message };
}
