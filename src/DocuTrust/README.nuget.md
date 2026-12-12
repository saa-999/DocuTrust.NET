![DocuTrust.NET logo](https://raw.githubusercontent.com/saa-999/DocuTrust.NET/main/assets/logo.png)

# DocuTrust.NET

Check what an uploaded file really is before your ASP.NET Core app trusts it.

There is a short video of the library in action on [GitHub](https://github.com/saa-999/DocuTrust.NET).

## What is DocuTrust.NET?

DocuTrust.NET is a .NET 8 library that identifies a file by its magic bytes and tells you whether it matches the type you expect. A PNG renamed to `report.pdf` fails, and so does a real PDF uploaded as `invoice.exe`. It plugs into ASP.NET Core dependency injection and works with `IFormFile`, streams and file paths.

## Features

- Detects the real file type from its signature with [FileSignatures](https://github.com/neilharvey/FileSignatures) and returns the MIME type and extension.
- Validates ASP.NET Core uploads (`IFormFile`), any `Stream`, or a file on disk.
- For uploads, also checks the client file name. A name whose extension differs from the expected type is rejected (aliases such as `jpg`/`jpeg` and `tif`/`tiff` are accepted). So are names with control characters or `:`, names with a folder path (`../`, `/`, `\`), Windows device names like `CON.pdf`, and names with a server script extension before the real one, like `shell.php.pdf`.
- Fails closed: an empty file or a missing expected extension never passes.
- Rejects ZIP and OLE containers over 100 MB before parsing them, and ZIP files with more than 65,535 entries or an unreadable directory.
- For path-based checks, refuses empty files and anything that is not a regular file (FIFOs, devices) without opening it.
- Restores the position of a seekable stream after validation.
- Returns plain result objects. Only bad input (null arguments, missing files, read errors) throws, as `DocuTrustValidationException`.
- One-line registration with `AddDocuTrust()`.

The package also contains PDF and Office content scanners, but they are internal in this version and not part of the public API.

## Installation

```bash
dotnet add package DocuTrust.NET
```

DocuTrust.NET targets `net8.0` and references the `Microsoft.AspNetCore.App` shared framework, so use it from an ASP.NET Core app or any .NET 8 project that can reference that framework.

## Quick start

Register the validator in `Program.cs` and use it in an endpoint:

```csharp
using DocuTrust.Core.Abstractions;
using DocuTrust.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDocuTrust();

var app = builder.Build();

app.MapPost("/upload", async (IFormFile file, IDocuTrustFileValidator validator) =>
{
    var result = await validator.ValidateFileAsync(file, ".pdf");
    if (!result.IsValid)
        return Results.BadRequest(result.Message);

    return Results.Ok(new { result.ActualMimeType, result.ActualExtension });
}).DisableAntiforgery();

app.Run();
```

## Usage

All methods are on `IDocuTrustFileValidator` and return a `DocuTrustValidationResult` with `IsValid`, `ActualMimeType`, `ActualExtension` and `Message`. The expected extension works with or without the leading dot.

### Validate an upload

```csharp
var result = await validator.ValidateFileAsync(file, ".docx");
```

Both the bytes and the client file name have to agree with `.docx`. Store the file under a name you generate, not the one the client sent.

### Validate a stream

```csharp
await using var stream = File.OpenRead(path);
var result = await validator.ValidateFileStreamAsync(stream, ".png");
// stream.Position is back where it was, so you can keep reading.
```

### Validate a file on disk

```csharp
var result = await validator.ValidateFilePathAsync("/srv/uploads/3f2a.bin", ".pdf");
```

The path is trusted input. DocuTrust follows symbolic links and does not prevent path traversal, so canonicalize any path that comes from outside and check that it stays inside your upload directory.

### Detect a file type

```csharp
var type = await validator.GetFileTypeAsync(path);
if (type.IsValid)
    Console.WriteLine($"{type.ActualMimeType} (.{type.ActualExtension})");
```

### Handle errors

A file of the wrong type comes back with `IsValid == false`. Exceptions are for input the validator cannot work with:

```csharp
using DocuTrust.Exceptions;

try
{
    var result = await validator.ValidateFilePathAsync(path, ".pdf");
    Console.WriteLine(result.IsValid ? "OK" : result.Message);
}
catch (DocuTrustValidationException ex)
{
    // Null or empty arguments, a missing file, a directory, or a read error.
    // ex.Message is a fixed string; the cause is in ex.InnerException.
    logger.LogWarning(ex.InnerException, "Validation could not run: {Message}", ex.Message);
}
```

A token that is already cancelled produces an `OperationCanceledException`.

### Without dependency injection

```csharp
using DocuTrust.Core.Services;

IDocuTrustFileValidator validator = new DocuTrustFileScanner();
```

## Samples

[samples/BasicUsage](https://github.com/saa-999/DocuTrust.NET/tree/main/samples/BasicUsage) is a console app that walks through every method above, including the failure cases. More detail is in the [docs](https://github.com/saa-999/DocuTrust.NET/tree/main/docs) folder.

## Changes in 1.2.0

- Upload names with a folder path (`../`, `/`, `\`) are rejected.
- Windows device names such as `CON.pdf` or `nul.pdf` are rejected.
- A server script extension before the real one, like `shell.php.pdf`, is rejected.
- ZIP files are checked for more than 65,535 entries before format detection, and a ZIP whose directory can't be read fails.

## Contributing and security

Issues and pull requests are welcome at https://github.com/saa-999/DocuTrust.NET. Report security issues privately to the maintainer instead of opening a public issue.

Development is paused for now because of my studies, so updates may be slow.

## License

MIT. DocuTrust.NET depends on [PdfPig](https://github.com/UglyToad/PdfPig) (Apache-2.0), [DocumentFormat.OpenXml](https://github.com/dotnet/Open-XML-SDK) (MIT) and [FileSignatures](https://github.com/neilharvey/FileSignatures) (MIT). See THIRD-PARTY-NOTICES.txt in the package.

Built by Saud Saad Al-Rashidi. Source: https://github.com/saa-999/DocuTrust.NET
