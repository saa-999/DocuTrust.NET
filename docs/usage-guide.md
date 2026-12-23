# Usage guide

## Which check to use

| You want to know | Use | Reads |
| --- | --- | --- |
| Whether a file is what its name says | `IDocuTrustFileValidator` | The signature, and the directory of a ZIP or OLE file |
| Whether a PDF or Office file acts by itself | `IDocuTrustContentScanner` | The whole file |

The two do not replace each other. A PDF that runs a script is a valid PDF, so the validator accepts it. The scanner takes the type from the bytes and does not look at the file name, so it does not notice a PDF called `invoice.exe`.

## Accept several types

The validator compares with one type at a time. Pick the expected type from a list of your own, and never from the upload alone:

```csharp
string[] allowed = [".pdf", ".docx", ".xlsx"];

string extension = Path.GetExtension(file.FileName).ToLowerInvariant();
if (!allowed.Contains(extension))
    return Results.BadRequest("Only PDF, Word and Excel files are accepted.");

var type = await validator.ValidateFileAsync(file, extension);
```

## Store the upload safely

A clean result says that the file is not active. It does not say where it is safe to put it.

- **Generate the name.** Use something like `Guid.NewGuid()`, and keep the client's name only as text in your database.
- **Store outside the web root**, so that no request can reach the file directly.
- **Send it as a download** with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, if you can from another domain. One file can be valid in two formats, for example PDF and HTML.
- **Scan before you share.** Keep a new upload where only your code can read it until it has passed.

## Choose limits

```csharp
builder.Services.AddDocuTrust(options =>
{
    options.MaxFileSizeBytes = 10 * 1024 * 1024;
    options.MaxDecompressedBytes = 64 * 1024 * 1024;
    options.ScanTimeout = TimeSpan.FromSeconds(20);
});
```

| Limit | Default | Can be changed |
| --- | --- | --- |
| File size | 100 MB | Yes, up to 150 MB for PDF. Office files stay at 100 MB. |
| Data decompressed from one file | 256 MB | Yes |
| Time for one scan | 2 minutes | Yes |
| One part of an Office file, decompressed | 20 MB | No |
| One PDF stream, decompressed | 64 MB | No |
| Compression ratio of parts and streams over 1 MB | 100 : 1 | No |
| Parts in an Office file | 5,000 | No |
| Documents embedded in each other | 3 levels | No |
| Objects visited in a PDF | 200,000 | No |

The options apply to the scanner. The validator has its own fixed limit of 100 MB and 65,535 entries for ZIP and OLE files.

ASP.NET Core refuses request bodies over 30,000,000 bytes by default, before DocuTrust.NET sees them. To accept larger files, raise `MaxRequestBodySize` as well.

## Explain a refusal

`Message` is a fixed text, so you can log it and show it. These are the common ones:

| Message contains | What it means | What a user can do |
| --- | --- | --- |
| `Encrypted` or `password-protected` | Nobody can look inside without the password. | Remove the password and upload again. |
| `JavaScript`, `/JS`, `/AA` | The PDF runs a script, or does something when it is opened. Forms that calculate totals do this. | Print it to a new PDF. |
| `Embedded file` | The PDF has an attachment. Some electronic invoices carry their XML this way. | Remove the attachment. |
| `VBA macros`, `Excel 4.0 (XLM)` | The document contains program code. | Save as `.docx`, `.xlsx` or `.pptx`. |
| `UNC path`, `network share` | Opening the file would send the user's Windows login to another computer. | Replace the link. |
| `Data connection` | The workbook loads outside data by itself. | Break the connection, or turn off refresh on open. |
| `size`, `ratio`, `budget`, `number of parts` | The file goes over a limit. | Split it, or raise the limit if it can be changed. |
| `damaged`, `corrupt`, `not a valid` | The structure cannot be read. | Open it and save it again. |

Do not build program logic on the text. It can change between versions; `IsClean`, `IsScanned` and `IsEncrypted` do not.

## What happens inside

**PDF.** The first pass reads the raw bytes in blocks of 64 KB and looks for dangerous names outside stream data. It also finds objects that nothing refers to and older versions of the document. The second pass parses the file once with PdfPig and follows every object from the document root. Values that are stored in another object are resolved before they are judged. The names in every compressed object are checked too.

PdfPig runs behind a guard, because a stack overflow in a parser ends the whole process and no `catch` can stop it. The first pass finds the places where PdfPig would follow a loop: page trees, name trees and objects that are only a reference. PdfPig gets to see the file with those places disabled, and the scan checks them itself, step by step and with a limit. All reading goes through a stream that stops the parser when the time is up.

**`.docx`, `.xlsx`, `.pptx`.** These are ZIP files. Each part is unpacked once, within a budget that counts the bytes that really come out. The scan checks its content type, its relationships, field codes, formulas and what its first bytes say it is. Two parts with one name are refused, because Office and a scanner might read different ones. At the end the Open XML SDK has to agree that the file is a document of its declared type.

**`.doc`, `.xls`, `.ppt`.** These are small file systems. The scan lists every storage and stream, reads the records where each program keeps macros, links and embedded objects, and then searches all bytes for what the structure does not reach. A file whose structure cannot be read is refused.

Documents embedded in other documents go through the same checks and share one budget.

## Threads and lifetime

`DocuTrustContentScanner` and `DocuTrustFileScanner` keep no state between calls. `AddDocuTrust()` registers the scanner as a singleton and the validator as scoped, and you can share either of them between threads.

A scan mostly uses the processor. If you expect many large uploads at once, limit how many you scan at the same time, for example with a `SemaphoreSlim`, or scan in a background worker.
