# Getting started with DocuTrust.NET

This page takes you from an empty project to an upload endpoint that checks what it receives.

## What you need

- The .NET 10 SDK, or the .NET 8 SDK for an app that still targets .NET 8
- An ASP.NET Core project, for example from `dotnet new webapi --use-controllers`

## 1. Install the package

```bash
dotnet add package DocuTrust.NET
```

## 2. Register the services

In `Program.cs`:

```csharp
using DocuTrust.Extensions;

builder.Services.AddDocuTrust();
```

This registers two services:

| Service | What it answers |
| --- | --- |
| `IDocuTrustFileValidator` | Is the file of the type I expect? |
| `IDocuTrustContentScanner` | Does the file do something by itself when someone opens it? |

## 3. Check an upload

Check the type first. It is quick, and it stops most wrong files before the scanner opens them.

```csharp
using DocuTrust.Core.Abstractions;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/[controller]")]
public class UploadController(IDocuTrustFileValidator validator, IDocuTrustContentScanner scanner) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Upload(IFormFile file, CancellationToken token)
    {
        var type = await validator.ValidateFileAsync(file, ".pdf", token);
        if (!type.IsValid)
            return BadRequest(type.Message);

        var scan = await scanner.ScanAsync(file, token);
        if (!scan.IsClean)
            return BadRequest(scan.IsEncrypted ? "Remove the password and try again." : scan.Message);

        return Ok("The file passed both checks.");
    }
}
```

## 4. Try it

Start the app. Send it a real PDF, then the same PDF under a wrong name. Use the address that the app prints when it starts:

```bash
curl -F "file=@report.pdf" http://localhost:5000/api/upload
curl -F "file=@report.pdf;filename=report.exe" http://localhost:5000/api/upload
```

The first request passes. The second one is refused, because the name does not say PDF.

## Next

- [Usage guide](usage-guide.md): how to store uploads, choose limits and explain a refusal
- [API reference](api-reference.md): every public type and member
- [samples/BasicUsage](../samples/BasicUsage): a console app you can run without a web server
