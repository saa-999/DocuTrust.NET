# API reference

## AddDocuTrust

Namespace `DocuTrust.Extensions`. Extension methods on `IServiceCollection`.

| Method | Description |
| --- | --- |
| `AddDocuTrust()` | Registers `IDocuTrustFileValidator` (scoped) and `IDocuTrustContentScanner` (singleton) with the default limits. |
| `AddDocuTrust(Action<DocuTrustScanOptions> configure)` | The same, with scan limits of your own. `configure` runs once, during the call. |

## IDocuTrustFileValidator

Namespace `DocuTrust.Core.Abstractions`. Implemented by `DocuTrust.Core.Services.DocuTrustFileScanner`. Every method returns `Task<DocuTrustValidationResult>` and takes an optional `CancellationToken` as its last parameter.

| Method | Description |
| --- | --- |
| `ValidateFileAsync(IFormFile file, string expectedExtension)` | Checks the signature and the client file name of an upload. |
| `ValidateFileStreamAsync(Stream fileStream, string expectedExtension)` | Checks the signature of a stream. Restores the position of a seekable stream. |
| `ValidateFilePathAsync(string filePath, string expectedExtension)` | Checks the signature of a file on disk. The path is trusted input. |
| `GetFileTypeAsync(string filePath)` | Detects the type of a file on disk without comparing it. The path is trusted input. |

`expectedExtension` works with or without the leading dot.

## DocuTrustValidationResult

Namespace `DocuTrust.Core.Models`.

| Property | Type | Description |
| --- | --- | --- |
| `IsValid` | `bool` | The file has the expected type. For `GetFileTypeAsync`: the type was recognised. |
| `ActualMimeType` | `string?` | The detected MIME type, such as `application/pdf`. |
| `ActualExtension` | `string?` | The detected extension without a dot, such as `pdf`. |
| `Message` | `string?` | A fixed text that explains the result. |

## IDocuTrustContentScanner

Namespace `DocuTrust.Core.Abstractions`. Implemented by `DocuTrust.Core.Services.DocuTrustContentScanner`. New in 1.3.0.

| Method | Description |
| --- | --- |
| `ScanAsync(IFormFile file, CancellationToken token = default)` | Scans an upload. The type comes from the bytes; the client file name is not used. |
| `ScanAsync(Stream stream, CancellationToken token = default)` | Scans a seekable stream from its beginning. Restores the position and leaves the stream open. |

Both return `Task<DocuTrustFileCheckResult>`.

`DocuTrustContentScanner` has two constructors: one without parameters for the default limits, and one that takes `DocuTrustScanOptions`.

## DocuTrustFileCheckResult

Namespace `DocuTrust.Core.Models`.

| Property | Type | Description |
| --- | --- | --- |
| `IsClean` | `bool` | The verdict. `true` only when the whole file was scanned and nothing was found. |
| `IsScanned` | `bool` | The scan looked at the content and reached a verdict. |
| `IsEncrypted` | `bool` | The document is encrypted. |
| `Message` | `string?` | A fixed text that explains the result. |
| `Page` | `string?` | Reserved. A content scan leaves it `null`. |
| `EncryptionPermissions` | `bool` | Reserved. Always `false`. |

## DocuTrustScanOptions

Namespace `DocuTrust.Core.Models`. New in 1.3.0. A setter throws `ArgumentOutOfRangeException` for a value that would switch the limit off.

| Property | Type | Default | Allowed |
| --- | --- | --- | --- |
| `MaxFileSizeBytes` | `long` | 100 MB | 1 byte to 150 MB |
| `MaxDecompressedBytes` | `long` | 256 MB | Above 0 |
| `ScanTimeout` | `TimeSpan` | 2 minutes | Above 0, up to 1 day |

## DocuTrustValidationException

Namespace `DocuTrust.Exceptions`. Thrown when a check could not run: a null argument, a missing file, a directory instead of a file, or a read error. `Message` is a fixed text without file names or paths; the cause is in `InnerException`.

A cancelled token gives an `OperationCanceledException` instead.
