using Microsoft.AspNetCore.Http;
using DocuTrust.Core.Models;

namespace DocuTrust.Core.Abstractions;

/// <summary>
/// Looks inside PDF, Word, Excel and PowerPoint files for content that does something when the file is opened:
/// scripts, macros, embedded programs, remote templates and links that leak credentials.
/// </summary>
/// <remarks>
/// <para>Validation and scanning answer different questions. <see cref="IDocuTrustFileValidator"/> says whether a file
/// is of the type you expect; a PDF that runs JavaScript is still a valid PDF. Use both, in that order.</para>
/// <para>Only <see cref="DocuTrustFileCheckResult.IsClean"/> means that a file passed. A file that is encrypted,
/// damaged, too large or of another type is never clean. This is not an antivirus: it finds active content, not known
/// malware.</para>
/// </remarks>
/// <example>
/// <code>
/// app.MapPost("/upload", async (IFormFile file, IDocuTrustFileValidator validator, IDocuTrustContentScanner scanner) =>
/// {
///     var type = await validator.ValidateFileAsync(file, ".pdf");
///     if (!type.IsValid)
///         return Results.BadRequest(type.Message);
///
///     var scan = await scanner.ScanAsync(file);
///     return scan.IsClean ? Results.Ok() : Results.BadRequest(scan.Message);
/// }).DisableAntiforgery();
/// </code>
/// </example>
public interface IDocuTrustContentScanner
{
    /// <summary>
    /// Scans an uploaded file. Its type is taken from its content; the client file name is not used.
    /// </summary>
    /// <param name="file">The uploaded file, usually bound from an ASP.NET Core form.</param>
    /// <param name="token">Cancels the scan.</param>
    /// <returns>
    /// A result with <see cref="DocuTrustFileCheckResult.IsClean"/> set to <see langword="true"/> when the whole file
    /// was scanned and nothing was found. <see cref="DocuTrustFileCheckResult.Message"/> gives the reason otherwise.
    /// </returns>
    /// <exception cref="DocuTrust.Exceptions.DocuTrustValidationException"><paramref name="file"/> is null or cannot be read.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="token"/> was cancelled.</exception>
    Task<DocuTrustFileCheckResult> ScanAsync(IFormFile file, CancellationToken token = default);

    /// <summary>
    /// Scans a stream from its beginning, wherever its position is. The position is restored and the stream stays open.
    /// </summary>
    /// <param name="stream">A seekable stream. Another stream is not scanned, and so not clean.</param>
    /// <param name="token">Cancels the scan.</param>
    /// <returns>The same result as for an uploaded file.</returns>
    /// <exception cref="DocuTrust.Exceptions.DocuTrustValidationException"><paramref name="stream"/> is null or cannot be read.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="token"/> was cancelled.</exception>
    /// <example>
    /// <code>
    /// await using var stream = File.OpenRead(path);
    /// var scan = await scanner.ScanAsync(stream);
    /// if (!scan.IsClean)
    ///     Console.WriteLine(scan.Message);
    /// </code>
    /// </example>
    Task<DocuTrustFileCheckResult> ScanAsync(Stream stream, CancellationToken token = default);
}
