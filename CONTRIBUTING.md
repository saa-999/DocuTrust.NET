# Contributing to DocuTrust.NET

DocuTrust.NET is a library for inspecting untrusted uploads. A change that makes a file pass is a security decision, not just a change in parser behavior.

## Before you start

- For a bug, use the [bug report form](https://github.com/saa-999/DocuTrust.NET/issues/new?template=bug_report.yml). For a new format, API or larger change, open a feature request first.
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not put bypasses, malicious documents, private files or credentials in public issues or pull requests.
- Read [STRUCTURE.md](STRUCTURE.md) before moving code between components. Read the relevant [security findings](SECURITY_FINDINGS.md) before changing an existing security check.

## Build and test

Install the .NET 10 SDK and the .NET 8 runtime. The library and tests target `net8.0` and `net10.0`.

Fork the repository, clone your fork and create a branch from `main` (for example `fix/pdf-scan-limit`). Keep a pull request focused on one change.

From the repository root:

```sh
dotnet restore tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj
dotnet build tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj --no-restore -c Release
dotnet test tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj --no-build -c Release
dotnet run --project samples/BasicUsage/BasicUsage.csproj -c Release
```

To run tests for one component while working:

```sh
dotnet test tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj -c Release --filter FullyQualifiedName~ValidatorTests
```

Before submitting, run the complete suite on both target frameworks. CI also checks direct and transitive packages for known vulnerabilities. If a check could not be run, state which one and why; do not claim it passed.

## Architecture

Respect the existing boundaries rather than introducing another scanning path:

| Location | Responsibility |
| --- | --- |
| `Core/Abstractions` | Public interfaces and their contracts |
| `Core/Models` | Result types and scan options |
| `Core/Services` | Type validation, scan dispatch and format-specific orchestration |
| `Core/Scanning` | Internal readers, format-specific rules, shared parsing and resource limits |
| `Core/Constants` | Built-in bounds |
| `Extensions` | Dependency injection registration |
| `Exceptions` | Library exception contract |
| `tests/DocuTrust.UnitTests/TestSupport` | Synthetic PDF, OOXML, compound-file and stream fixtures |

- `IDocuTrustFileValidator` checks the actual file type and applicable filename rules. `IDocuTrustContentScanner` checks active content in supported PDF and Office formats. A valid type is not a clean document. Do not merge their verdicts or weaken the distinction.
- Keep format parsing and threat rules internal. Expose a new public type or method only when it is needed by consumers, not simply to make an implementation easier to call.
- Put shared checks and resource accounting in existing helpers (such as `LinkRules`, `ScanBudget`, `PdfScanLimits` and `OfficeScanLimits`) instead of duplicating them in individual scanners.
- `AddDocuTrust()` registers the validator as scoped and the content scanner as a singleton. Keep per-scan state local to a call and preserve thread safety. Do not store a caller's stream, document or mutable scan state on a shared service.

See [STRUCTURE.md](STRUCTURE.md) for the format-specific readers and rules.

## C# conventions

- Follow [.editorconfig](.editorconfig): four-space indentation, newline at end of file, no trailing whitespace; `_camelCase` for private fields. Use PascalCase for types, methods and properties, camelCase for parameters and locals, file-scoped namespaces and nullable annotations.
- Give methods names that describe the operation and result. Keep each function focused on one operation; prefer guard clauses when they make invalid input and failure paths easier to read.
- Use `Async` for asynchronous methods, pass the caller's `CancellationToken` through to work that supports it, and use `ConfigureAwait(false)` in library awaits, as the existing code does. Do not block on tasks or use `async void` in the library.
- Use the existing result types and exception contract. A normal rejection is a result, invalid arguments and I/O failures follow the documented exception contract, and caller cancellation remains cancellation. Do not swallow unexpected exceptions and return success.
- Keep XML documentation for public contracts: parameter meaning, return value, exceptions and stream ownership where relevant. For implementation comments, explain the reason behind an invariant, parser workaround or security decision only when the code does not make it obvious. Avoid line-by-line narration, boilerplate comments and speculative abstractions.
- Preserve existing style in touched files. Do not reformat unrelated code, change public signatures or add dependencies for convenience. Discuss a new dependency or breaking change first. The library builds with warnings as errors.

## Security invariants

Every byte, filename, container entry, declared size, offset and reference from a file is untrusted. In particular:

- **Fail closed.** A scan that cannot complete, does not support a format, exceeds a limit or cannot inspect encrypted content must never return `IsClean = true`. `IsScanned` is not, by itself, a clean verdict. Do not silently skip unreadable or unexamined parts and report a clean result.
- **Bound resource use.** Validate sizes and ranges before allocating, reading or indexing. Use the existing size, count, decoded-byte, nesting and time limits. Account for all parts and nested packages against the shared scan budget. Use bounded reads or pooled buffers where appropriate, and return rented buffers on all paths.
- **No side effects from uploaded content.** Do not execute document content, follow document links, fetch remote resources, resolve external XML entities or extract archive paths onto the host filesystem. Inspect bytes in-process within the documented limits.
- **Preserve stream ownership and cancellation.** Do not close caller-owned streams. Restore a seekable stream's position where the public contract promises it, including failure paths. Keep scan deadline expiry distinct from caller cancellation. Do not claim a timeout can interrupt a third-party parser where the implementation cannot do so.
- **Keep messages safe.** Public result messages and exception messages must not echo untrusted filenames, paths, document text or secrets. Do not add telemetry or network access for uploaded files.
- **Do not overpromise.** This library checks supported types and listed active-content rules, not all malware. If coverage or a limitation changes, update the relevant contract and documentation. Discuss changes to rejection policy before accepting files that used to fail.

## Tests and compatibility

Use xUnit in `tests/DocuTrust.UnitTests`. Follow the existing `Method_Scenario_ExpectedResult` test naming pattern and use `[Theory]` when cases share the same behavior.

For a parser or scanner fix, include a small synthetic regression fixture that fails on the original behavior and passes with the fix, plus an ordinary clean file to catch false positives. Use the existing `TestSupport` builders; never commit actual malware, private customer documents or samples without permission.

When a change touches limits or stream handling, test boundary values, malformed or truncated input, cancellation and stream position/ownership as applicable. When a shared scanner changes, consider parallel calls. Assert the verdict and relevant result flags, not merely that the method returned.

Keep the public API compatible with applications already using the NuGet package. A change to default limits, accepted formats, result flags or exceptions can break a consumer even without a signature change. Document those changes in the [CHANGELOG](CHANGELOG.md) and, as needed, the [API reference](docs/api-reference.md), [usage guide](docs/usage-guide.md) and NuGet README (`src/DocuTrust/README.nuget.md`). Do not bump package versions, create releases or publish packages from a contribution branch.

## Pull requests

Explain the problem, the change, its effect on security and compatibility, and the exact checks you ran. Link the issue if one exists. Separate unrelated cleanup from functional changes, and keep existing tests unless the behavior has explicitly changed and the replacement test covers it.

The maintainer reviews and merges changes. A green CI run is required evidence, not a substitute for reviewing the security behavior.
