# Changelog

Versions follow [Semantic Versioning](https://semver.org/). Codes such as DT-053 point to the entry in [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md).

## 1.3.0 (not released yet)

### Before you upgrade

No public type or method changed, so your code compiles as before. Results can differ:

- **Validation** refuses client file names over 255 characters and names with `<`, `>`, `"`, line separators, or characters that reverse text on screen.
- **Validation** accepts `.jpeg`, `.tiff`, `.html` and `.mpeg` as the expected extension. These refused every file before.
- **`AddDocuTrust()`** also registers `IDocuTrustContentScanner`.
- To **build the repository** you need the .NET 10 SDK.

### Added

- `IDocuTrustContentScanner` and `DocuTrustContentScanner` scan PDF, Word, Excel and PowerPoint files for active content (DT-040).
- `DocuTrustScanOptions` and `AddDocuTrust(options => ...)` set the file size, the decompressed size and the time of a scan.
- The package contains a build for .NET 10.
- `SECURITY.md`, this changelog, and rewritten guides.

### Security

In PDF files:

- Compressed streams are measured before they are unpacked, so a decompression bomb cannot fill the memory (DT-043).
- Values stored in another object are resolved before they are judged (DT-048).
- The word `stream` in a comment or string no longer hides the objects after it (DT-050).
- Base addresses, article threads, external stream data and file references on a network share are checked (DT-051).
- The names in every compressed object are checked, also in objects that nothing refers to (DT-052).
- A small file can no longer crash the process with a page tree, name tree or reference that leads back to itself (DT-062), or keep a scan busy for minutes (DT-063). The time limit now stops the PDF parser too.
- An object with more than one value is refused, because programs disagree on which one counts (DT-066).

In Word, Excel and PowerPoint files:

- Packages that two programs could read in different ways are refused (DT-053).
- Imported HTML and RTF (DT-054), ActiveX controls, ribbon callbacks and data connections that refresh by themselves (DT-055) are refused.
- The targets of Word field codes such as `INCLUDEPICTURE` are checked (DT-056).
- Word field codes are read the way Word reads them. A DDE field could be hidden behind deleted or hidden text, in ordinary text, or in alternative content (DT-065).
- Embedded OLE objects (DT-057) and `.doc`, `.xls` and `.ppt` files (DT-058) are read by their structure instead of searched for a few words. This finds Excel 4.0 macros, linked objects and run-program actions.

Everywhere:

- One rule judges all link targets, and spaces, control characters and percent-encoding no longer hide one (DT-049).
- Deceptive characters in client file names are refused (DT-059).

### Fixed

- Ordinary `.ppt` files were reported as password-protected, and protected ones were not recognised (DT-061).
- `.doc` and `.xls` files were refused when their text contained the word "Shell" or "Execute" (DT-058).
- The expected extension `.jpeg` refused every file (DT-060).
- `tel:` links were refused.
- Some damaged PDF files made the scan throw an exception. They are refused as damaged now (DT-064).

### Faster

- Scan of a PDF with a 32 MB image: 25 times faster. Scan of a PDF manual with 6,842 pages: about the same time to 30 % less, with half the memory. Scan of a `.doc` with 19 MB of text: 3.8 times faster.
- Check of a ZIP directory with 60,000 entries in an unbuffered file: 325 ms before, 2.6 ms now.
- Scan of a workbook with 60,000 formulas: 80 % less memory allocated.
- Slower: a small PDF exported from Word or Excel takes up to twice as long (1 to 8 ms more), because its compressed objects are checked now.

### Project

- GitHub Actions are pinned to commits, and Dependabot proposes updates.

## 1.2.0 (2026-12-12)

- Client file names with a folder path, Windows device names and hidden server script extensions are refused (DT-045, DT-046, DT-047).
- ZIP files with more than 65,535 entries, or with a directory that cannot be read, are refused before format detection (DT-044).

## 1.1.0 (2026-10-13)

- A security audit fixed 38 findings in the validator, the scanners and the dependencies (DT-001 to DT-039).
- An empty expected extension never passes, and the extension of the client file name has to match (DT-029, DT-030).
- Messages and exceptions no longer contain file names, paths or parser details (DT-016, DT-033).
- Releases are published from GitHub Actions with NuGet trusted publishing.

## 1.0.2 (2026-05-09)

- First fixes for memory use and for weaknesses in the PDF and Office scanners.

## 1.0.1 (2026-04-29)

- First version on NuGet.
