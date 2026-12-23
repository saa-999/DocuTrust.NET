namespace DocuTrust.Core.Models;

/// <summary>
/// The result of a content scan by <see cref="DocuTrust.Core.Abstractions.IDocuTrustContentScanner"/>.
/// </summary>
/// <remarks>
/// <see cref="IsClean"/> is the verdict. The other properties say why a file did not pass.
/// </remarks>
/// <example>
/// <code>
/// var scan = await scanner.ScanAsync(file);
/// if (!scan.IsClean)
///     return Results.BadRequest(scan.IsEncrypted ? "Remove the password and try again." : scan.Message);
/// </code>
/// </example>
public class DocuTrustFileCheckResult
{
    /// <summary>
    /// <see langword="true"/> when the scan found no threat. A file that was not fully scanned is never clean.
    /// </summary>
    public bool IsClean { get; set; }

    /// <summary>
    /// <see langword="true"/> when the document is encrypted or password protected.
    /// </summary>
    public bool IsEncrypted { get; set; }

    /// <summary>
    /// <see langword="true"/> when the scan looked at the content and reached a verdict; a damaged file and one that
    /// decompresses to too much are refused this way. <see langword="false"/> when there was nothing it could look at:
    /// the file is encrypted, too large or of another type, or the time ran out.
    /// </summary>
    public bool IsScanned { get; set; }

    /// <summary>
    /// Reserved. The current scanners never set it, so it is always <see langword="false"/>.
    /// </summary>
    public bool EncryptionPermissions { get; set; }

    /// <summary>
    /// Reserved for text extraction. A content scan leaves it <see langword="null"/>.
    /// </summary>
    public string? Page { get; set; }

    /// <summary>
    /// A short explanation of the outcome.
    /// </summary>
    public string? Message { get; set; }
}
