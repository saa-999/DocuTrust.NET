<p align="center">
  <img src="assets/logo.png" alt="DocuTrust.NET logo" width="260">
</p>

<h1 align="center">DocuTrust.NET</h1>

<p align="center">Check what an uploaded file really is, and what it does when someone opens it, before your ASP.NET Core app trusts it.</p>

<p align="center">
  <a href="https://www.nuget.org/packages/DocuTrust.NET/"><img src="https://img.shields.io/nuget/v/DocuTrust.NET.svg" alt="NuGet"></a>
  <a href="https://www.nuget.org/packages/DocuTrust.NET/"><img src="https://img.shields.io/nuget/dt/DocuTrust.NET.svg" alt="NuGet downloads"></a>
  <img src="https://img.shields.io/badge/.NET-8.0%20%7C%2010.0-512BD4.svg" alt=".NET 8.0 and 10.0">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://github.com/saa-999/DocuTrust.NET/actions/workflows/build.yml"><img src="https://github.com/saa-999/DocuTrust.NET/actions/workflows/build.yml/badge.svg" alt="Build"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-the-scan-refuses">What it refuses</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#performance">Performance</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

```bash
dotnet add package DocuTrust.NET
```

## What is DocuTrust.NET?

An upload form that accepts "PDF only" has two questions to answer, and DocuTrust.NET answers both:

1. **Is this really a PDF?** The validator reads the file's signature instead of trusting its name. A PNG renamed to `report.pdf` fails, and so does a real PDF uploaded as `invoice.exe`.
2. **Is it safe to open?** The content scanner looks inside PDF, Word, Excel and PowerPoint files for things that act by themselves: scripts, macros, embedded programs, remote templates, and links that leak credentials.

Both fail closed: a file that is damaged, encrypted, too large or cannot be read never passes. DocuTrust.NET works with `IFormFile`, streams and file paths, and it runs inside your process, so no file is sent anywhere.

## See it in action

| Upload | Validator (`.pdf` or `.docx` expected) | Content scanner |
| --- | --- | --- |
| A real, ordinary `report.pdf` | passes | clean |
| A PNG renamed to `report.pdf` | **refused**: it is not a PDF | not reached |
| `shell.php.pdf` | **refused**: deceptive file name | not reached |
| A PDF that runs JavaScript | passes: it is a real PDF | **refused** |
| A `.docx` with a DDE field | passes: it is a real Word file | **refused** |
| A PDF that needs a password | passes | **refused**: nobody can look inside |

The last three rows are why checking the type alone is not enough.

## What's new in 1.3.0

- **Content scanning is public.** `IDocuTrustContentScanner` gives your code the PDF and Office scanners that used to be internal.
- **Limits are yours to set.** `AddDocuTrust(options => ...)` changes the file size, the decompressed size and the time a scan may take.
- **19 security fixes.** Among them: small PDF files that crashed the whole process, Word DDE fields disguised with deleted or hidden text, scripts hidden behind indirect PDF values, macros hidden by duplicate ZIP entries, Excel 4.0 macros in `.xls` files, and file names that show another extension than they have.
- **Fewer false alarms.** Ordinary `.ppt` files are no longer reported as password-protected, and a `.doc` or `.xls` file is no longer refused for containing the word "Shell".
- **Faster on large files.** A PDF with a 32 MB image scans about 25 times faster.
- **.NET 10** is supported next to .NET 8.

Some files that used to pass are refused now. Read the [changelog](CHANGELOG.md) before you upgrade.

## Installation

```bash
dotnet add package DocuTrust.NET --version 1.3.0
```

The package targets `net8.0` and `net10.0` and uses the `Microsoft.AspNetCore.App` shared framework. Microsoft's support for .NET 8 ended in November 2026, so prefer .NET 10 for a new app.

## Quick start

Register the services in `Program.cs`, then check the type first and the content second:

```csharp
using DocuTrust.Core.Abstractions;
using DocuTrust.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDocuTrust();

var app = builder.Build();

app.MapPost("/upload", async (
    IFormFile file,
    IDocuTrustFileValidator validator,
    IDocuTrustContentScanner scanner,
    CancellationToken token) =>
{
    var type = await validator.ValidateFileAsync(file, ".pdf", token);
    if (!type.IsValid)
        return Results.BadRequest(type.Message);

    var scan = await scanner.ScanAsync(file, token);
    if (!scan.IsClean)
        return Results.BadRequest(scan.Message);

    // Save the file under a name that you generate, never under file.FileName.
    return Results.Ok();
}).DisableAntiforgery();

app.Run();
```

`DisableAntiforgery()` keeps the example short. Leave it out if your users sign in with cookies.

## How it works

```mermaid
flowchart TD
    upload([Uploaded file]) --> type["<b>Validator</b><br/>Do the bytes and the name match the expected type?"]
    type -- yes --> pick["<b>Content scanner</b><br/>Is it a PDF or Office file within the size limit?"]
    pick -- PDF --> pdf["Search the raw bytes, then<br/>follow every object from<br/>the document root"]
    pick -- "docx, xlsx, pptx" --> package["Unpack each part within a<br/>budget; check type, links,<br/>fields and embedded files"]
    pick -- "doc, xls, ppt" --> legacy["List every stream, read the<br/>records of the format, then<br/>search the raw bytes"]
    pdf --> verdict["Was everything read, and nothing found?"]
    package --> verdict
    legacy --> verdict
    verdict -- yes --> clean([Clean])
    verdict -- no --> refused([Refused])
```

The type is always taken from the bytes. A "no" at any step, a limit, a timeout or a parse error also ends in "refused". Documents embedded in other documents take the same path.

## What the scan refuses

| Format | Refused when the file has |
| --- | --- |
| PDF | JavaScript, programs to launch, automatic triggers, form submission, embedded files, XFA forms, multimedia and 3D content, actions that open other files, or a ZIP archive hidden in the PDF |
| `.docx` `.xlsx` `.pptx` | VBA or Excel 4.0 macros, DDE, ActiveX controls, embedded programs, OLE packages, Equation Editor objects, remote templates and frames, imported HTML or RTF, or data connections that refresh by themselves |
| `.doc` `.xls` `.ppt` | The same kinds of content, read from the structure of the file |
| All of them | Links to scripts, local files, network shares or other programs. Decompression bombs, password protection, and structure that is damaged or can be read in two ways |

Links that start with `http:`, `https:`, `mailto:` or `tel:` are fine. A document embedded in another one is scanned the same way.

## Usage

### Read the result of a scan

`IsClean` is the verdict. The other properties say why a file did not pass:

| `IsClean` | `IsScanned` | `IsEncrypted` | Meaning |
| --- | --- | --- | --- |
| `true` | `true` | `false` | Nothing was found. |
| `true` | `true` | `true` | An encrypted PDF that opens without a password. It was scanned and nothing was found. |
| `false` | `true` | either | Active content was found, or the file is damaged. `Message` says which. |
| `false` | `false` | `true` | The file needs a password, so nobody could look inside. |
| `false` | `false` | `false` | Not a PDF or Office file, too large, or the time ran out. |

`Message` is a fixed text without file names or paths, so it is safe to log and to show.

### Set your own limits

```csharp
builder.Services.AddDocuTrust(options =>
{
    options.MaxFileSizeBytes = 10 * 1024 * 1024;          // default 100 MB
    options.MaxDecompressedBytes = 64 * 1024 * 1024;      // default 256 MB
    options.ScanTimeout = TimeSpan.FromSeconds(20);       // default 2 minutes
});
```

A file that goes over a limit does not pass. If you only expect small files, lower limits cost an attacker's file less of your memory and time.

### Validate an upload

```csharp
var result = await validator.ValidateFileAsync(file, ".docx");
```

The bytes and the client file name both have to agree with `.docx`. The expected extension works with or without the dot, and `jpg`/`jpeg` or `tif`/`tiff` count as the same. The result has `IsValid`, `ActualMimeType`, `ActualExtension` and `Message`.

Names that are meant to deceive are refused: folder paths (`../x.pdf`), Windows device names (`CON.pdf`), a server script extension before the real one (`shell.php.pdf`), characters that reverse the text on screen, and names over 255 characters.

### Work with a stream

```csharp
await using var stream = File.OpenRead(path);
var type = await validator.ValidateFileStreamAsync(stream, ".pdf");
var scan = await scanner.ScanAsync(stream);
// The stream is still open and its position is back where it was.
```

The scanner needs a seekable stream. It does not scan any other, and reports it as not clean.

### Work with a file on disk

```csharp
var result = await validator.ValidateFilePathAsync("/srv/uploads/3f2a.bin", ".pdf");
var type = await validator.GetFileTypeAsync("/srv/uploads/3f2a.bin");
```

The path is trusted input. DocuTrust.NET follows symbolic links and does not stop path traversal, so never build the path from what a user typed.

### Handle errors

A file that does not pass is a normal result, not an exception. `DocuTrustValidationException` means that the check could not run:

```csharp
using DocuTrust.Exceptions;

try
{
    var scan = await scanner.ScanAsync(file);
    Console.WriteLine(scan.IsClean ? "OK" : scan.Message);
}
catch (DocuTrustValidationException ex)
{
    // A null argument, or a file that cannot be read. Treat the file as refused.
    logger.LogWarning(ex, "The scan could not run");
}
```

A cancelled token gives an `OperationCanceledException`.

### Without dependency injection

```csharp
using DocuTrust.Core.Services;

IDocuTrustFileValidator validator = new DocuTrustFileScanner();
IDocuTrustContentScanner scanner = new DocuTrustContentScanner();
```

Both can be shared between threads.

## Limitations

- **It is not an antivirus.** It finds active content, not known malware, and it cannot know about a flaw in one particular PDF reader. For high-risk uploads, run an antivirus engine as well.
- **Some harmless files are refused.** A form with calculation scripts, a workbook with your own macros and a PDF with an attachment all look like the real threat. That includes electronic invoices that carry their XML inside the PDF.
- **Only PDF and Office files are scanned.** Images, HTML, RTF, CSV and archives are not clean, because nobody looked inside.
- **Not covered inside Office files:** WordBasic macros from Word 95 and older, task-pane add-ins, hyperlinks in legacy files, and `.doc` field codes that are stored in several pieces or disguised with deleted or hidden text.
- **The parsers run in your process.** The time limit stops the PDF parser wherever it reads the file, but it cannot interrupt a single long call into the Office parser. A bug in a parser can still end your process. If you scan files from strangers all day, do it in a separate worker with a memory limit.

## Performance

Scan time compared with 1.2.0 on the same machine, .NET 8, both versions taking turns in one process:

| File | Time |
| --- | --- |
| PDF with a 32 MB image | 25 times faster |
| `.doc` with 19 MB of text | 3.8 times faster |
| `.docx` with 4,000 parts | 14 % less |
| Ordinary `.docx`, `.xlsx`, `.pptx` | about the same |
| PDF manual with 6,842 pages (45 MB) | about the same to 30 % less, with half the memory allocated |
| Small PDF with 20 links | about the same |
| PDF of 150 KB exported from Word or Excel | up to twice as long (1 to 8 ms more), because the objects inside its compressed streams are checked too |

Large files are read in blocks of 64 KB from a shared pool, so the raw scan of a large PDF does not load it into memory. The keyword search uses one automaton, so its cost does not grow with the number of keywords.

## Samples and documentation

[samples/BasicUsage](samples/BasicUsage) is a console app that walks through both services, including the failure cases. It needs the .NET 10 SDK:

```bash
dotnet run --project samples/BasicUsage
```

- [Getting started](docs/getting-started.md): from an empty project to a checked upload
- [Usage guide](docs/usage-guide.md): how to store uploads, choose limits and explain a refusal
- [API reference](docs/api-reference.md): every public type and member
- [Security findings](SECURITY_FINDINGS.md): each weakness that was found, how it was fixed, and the test that guards it

## Contributing

Issues and pull requests are welcome. Read the [contribution guide](CONTRIBUTING.md) for the project layout, coding conventions, security requirements and review process. You need the .NET 10 SDK and the .NET 8 runtime. Run the tests before you open a pull request:

```bash
dotnet test tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj
```

A change to a scanner needs a test with a file that shows the problem: it has to fail without the change and pass with it. CI runs the tests on both frameworks and fails on packages with known vulnerabilities.

## Security

Please do not open a public issue for a vulnerability. [SECURITY.md](SECURITY.md) says how to report one.

## License

DocuTrust.NET is released under the [MIT License](LICENSE). It depends on [PdfPig](https://github.com/UglyToad/PdfPig) (Apache-2.0), [DocumentFormat.OpenXml](https://github.com/dotnet/Open-XML-SDK) (MIT) and [FileSignatures](https://github.com/neilharvey/FileSignatures) (MIT); see [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

Built by Saud Saad Al-Rashidi ([sa3od34ki@gmail.com](mailto:sa3od34ki@gmail.com)). Source: https://github.com/saa-999/DocuTrust.NET

> [!NOTE]
> Development is paused for now because of my studies, so updates may be slow.
