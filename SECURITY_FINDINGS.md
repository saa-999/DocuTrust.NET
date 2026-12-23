# DocuTrust.NET — Security Findings Log

- **Audit date:** 2026-10-13
- **Commit audited:** `7cd6c36f23f0ae7eda5393db47bcf93b99c4b1d1` (tag/version `v1.0.2`)
- **Branch with fixes:** `security/audit-2026-10` (local only, nothing pushed)
- **Scope:** `src/DocuTrust/**`, `tests/DocuTrust.UnitTests/**`, `.github/workflows/build.yml`, NuGet dependency graph.

## Baseline

Toolchain: .NET SDK 8.0.131 (Ubuntu 24.04 `dotnet-sdk-8.0` package), runtime 8.0.31.

| Step | Result |
| --- | --- |
| `dotnet restore DocuTrust.slnx` | **Fails**: `MSB4068: The element <Solution> is unrecognized`. `.slnx` needs SDK ≥ 9.0.200, and CI pins `8.0.x` (see DT-038). Projects were restored individually instead. |
| `dotnet restore tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj` | OK (restores the library too). |
| `dotnet build` | OK, 0 warnings, 0 errors (`TreatWarningsAsErrors` on). |
| `dotnet test` | **4 passed**, 0 failed, 0 skipped. |
| `dotnet list package --vulnerable --include-transitive` (library) | `OpenMcdf 3.1.0` (transitive via `FileSignatures 7.0.0`), Moderate: GHSA-jxpf-xq2m-q525 (CVE-2026-41511), GHSA-5qwm-7pvp-w988 (CVE-2026-45785). |
| same (test project) | `OpenMcdf 3.1.0` (as above); `System.Net.Http 4.3.0` High (GHSA-7jgj-8wvc-jh57); `System.Text.RegularExpressions 4.3.0` High (GHSA-cmhx-cq75-c4mj). Both come via `xunit 2.6.2 → NETStandard.Library 1.6.1`. |
| `dotnet list package --outdated` (library) | `FileSignatures 7.0.0 → 7.3.0`, `PdfPig 0.1.14 → 0.1.16`. `DocumentFormat.OpenXml 3.5.1` is current. |
| same (test project) | `Microsoft.NET.Test.Sdk 17.8.0 → 18.11.0`, `PdfPig 0.1.14 → 0.1.16`, `xunit 2.6.2 → 2.9.3`, `xunit.runner.visualstudio 2.5.4 → 4.0.1`. |

Empirical probes run before the fixes (scratch program, not committed):

- An `.xlsx` sent to `DocuTrustOfficeScanner.ScanFileContentAsync` is reported as *"Word document is clean."* (DT-014).
- An encrypted PDF with an `/OpenAction` JavaScript returns `IsClean = true` (DT-019).
- .NET 8 `ZipArchive` **does** stop decompression at the declared uncompressed size (a 10 MB entry patched to declare 100 bytes yields 100 bytes). This changes the zip-bomb lead (DT-009).
- PdfPig 0.1.14 decodes `#xx` escapes in names (`/J#61vaScript` → `JavaScript`) (DT-024).
- `FileFormatInspector.DetermineFileFormat` seeks the caller's stream to 0, inspects from offset 0, and leaves it at 0 (DT-032).
- Any upload with the OLE/CFB magic reaches `OpenMcdf` from `ValidateFileAsync` (stack trace `OpenMcdf.Header.set_MiniSectorShift`) (DT-035).

## Results after the audit

| Check | Result |
| --- | --- |
| `dotnet build` (Debug and Release, `TreatWarningsAsErrors`) | OK, 0 warnings, 0 errors |
| `dotnet test` | **225 passed**, 0 failed, 0 skipped (4 pre-existing tests unchanged and passing) |
| `dotnet list package --vulnerable --include-transitive` | No vulnerable packages (library and tests) |
| `dotnet list package --outdated` (library) | Up to date (`DocumentFormat.OpenXml` 3.5.1, `FileSignatures` 7.3.0, `PdfPig` 0.1.16) |
| `dotnet list package --outdated` (tests) | `Microsoft.NET.Test.Sdk` 17.8.0 (18.11.0 available), `xunit.runner.visualstudio` 2.8.2 (4.x targets xunit v3); not vulnerable |

| Severity | Total | Fixed | Not an issue | Open – Recommendation |
| --- | --- | --- | --- | --- |
| Critical | 0 | 0 | 0 | 0 |
| High | 23 | 23 | 0 | 0 |
| Medium | 23 | 23 | 0 | 0 |
| Low | 15 | 15 | 0 | 0 |
| Info | 5 | 2 | 3 | 0 |
| **Total** | **66** | **63** | **3** | **0** |

DT-044 to DT-047 were added in December 2026 on `fix/security-hardening-2026-12`, against `c71aca7`. DT-043 was
merged and reverted in November 2026 and is restored for 1.3.0. DT-048 to DT-066 come from a second review in December
2026, on `security/hardening-and-performance`, against `62c6b5f` (1.2.0). Their new tests were run against the old code to
see them fail, and the Office scanner was checked with 17 files written by Word, Excel and PowerPoint. DT-062 to DT-064 were found by
fuzzing. After the fix, more than 700,000 damaged PDF files and 100,000 damaged Office files were scanned without a crash,
an exception or a scan over 1.5 seconds. The same fuzzer ends the process of the old code within seconds.
DT-065 and DT-066 were found by reviewing the finished changes. How Word reads each field form was measured with Word itself.
With these two fixes, another 340,000 damaged PDF files and 117,000 damaged Office files caused no crash and no exception.

The custom pool (`DoucTrustMemoryPool`, `IMemoryPool`) is deleted. All buffering uses
`ArrayPool<byte>.Shared` through `PooledChunkReader` (64 KB windows plus keyword overlap, explicit counts, one
`Return(..., clearArray: true)` in `finally`) or bounded streaming. No code path loads a whole upload into a pooled
array. Every commit is local on `security/audit-2026-10`; **nothing was pushed**.

## Summary

| ID | Title | Severity | Status |
| --- | --- | --- | --- |
| DT-001 | Integer overflow in custom pool `Rent` (`1 << 31`) | Low | Fixed |
| DT-002 | Custom pool `Return` accepts arrays of any length | Low | Fixed |
| DT-003 | Pooled buffers holding file contents are never cleared (static pool) | Low | Fixed |
| DT-004 | Custom pool retains up to ~12.8 GB of LOH arrays (memory DoS) | High | Fixed |
| DT-005 | Non-atomic bucket count check-then-add in custom pool | Low | Fixed |
| DT-006 | `(int)stream.Length` narrowing cast; trusts stream length over size check | Medium | Fixed |
| DT-007 | Single non-looped `ReadAsync` leaves the tail of legacy files unscanned | Medium | Fixed |
| DT-008 | Whole-file string decoding (≈3× memory); UTF-16 only at even offsets; `Ole10Native` check dead | Medium | Fixed |
| DT-009 | Zip bomb: no total budget, no ratio limit, CD read before count check, extraction unchecked | High | Fixed |
| DT-010 | Macro detection relies on the part name `vbaProject.bin` only | High | Fixed |
| DT-011 | Embedded payload detection: case-sensitive, incomplete list, no content sniffing, OLE/nested not inspected | High | Fixed |
| DT-012 | DDE detection gaps and fail-open `catch {}` | High | Fixed |
| DT-013 | Relationship analysis gaps and exponential traversal | High | Fixed |
| DT-014 | Every OOXML package is inspected as Word (Excel/PowerPoint branches dead) | Low | Fixed |
| DT-015 | Encrypted Office documents (legacy and CFB-wrapped OOXML) reported clean | High | Fixed |
| DT-016 | Office results echo `ex.Message` and ZIP entry names (disclosure, log injection) | Medium | Fixed |
| DT-017 | Office `GetPageAsync` reports `IsClean = true` without scanning; swallows parse errors | Medium | Fixed |
| DT-018 | Scanners reuse one stream with `Position` resets (non-seekable streams crash) | Low | Fixed |
| DT-019 | Undecryptable encrypted PDFs reported `IsClean = true` | High | Fixed |
| DT-020 | PDF action chain: depth limit fails open; `/Next` arrays ignored | High | Fixed |
| DT-021 | PDF objects that are streams with declared `/Length` > 25 MB are skipped | Medium | Fixed |
| DT-022 | Missing PDF action types, annotation subtypes, form-field `/AA`, URI schemes | High | Fixed |
| DT-023 | PDF objects off the hard-coded paths are never inspected; no raw-byte defense in depth | Medium | Fixed |
| DT-024 | `#xx`-escaped PDF names bypass structural checks | Info | Not an issue |
| DT-025 | PDF `GetPageAsync` reports `IsClean = true` without a threat scan; file parsed 2–3 times | Medium | Fixed |
| DT-026 | No PDF page-count, glyph or extracted-text limits | Medium | Fixed |
| DT-027 | PDF/ZIP polyglots not detected | Low | Fixed |
| DT-028 | PdfPig 0.1.14 has known infinite-recursion (stack overflow) bugs | High | Fixed |
| DT-029 | Empty `expectedExtension` makes `ValidateFileAsync` accept any type, including executables | High | Fixed |
| DT-030 | Client filename extension ignored (double extensions, docs claim otherwise) | Medium | Fixed |
| DT-031 | Validator has no size limit before container (ZIP/OLE) parsing | Medium | Fixed |
| DT-032 | Validator leaves the caller's stream at a changed position | Low | Fixed |
| DT-033 | Validator exceptions embed the client filename and full path | Low | Fixed |
| DT-034 | Path APIs block forever on FIFOs/devices; no regular-file checks | Medium | Fixed |
| DT-035 | Vulnerable `OpenMcdf 3.1.0` (uncatchable infinite loops) reachable from uploads | High | Fixed |
| DT-036 | Vulnerable test-only transitive packages (`System.Net.Http`, `System.Text.RegularExpressions`) | Low | Fixed |
| DT-037 | `FileSize` constants use `int` arithmetic | Info | Fixed |
| DT-038 | CI never runs tests (and cannot read `.slnx` with SDK 8) | Low | Fixed |
| DT-039 | No scan time limits | Medium | Fixed |
| DT-040 | Content scanners are internal; public API only checks magic bytes | Info | Fixed |
| DT-041 | XML parsing: DTD/XXE settings | Info | Not an issue |
| DT-042 | Thread safety of shared instances (other than the pool) | Info | Not an issue |
| DT-043 | PDF decompression bomb: compressed streams decoded without size limits | High | Fixed |
| DT-044 | Validator lets ZipArchive load any number of directory records | Medium | Fixed |
| DT-045 | Client file name may contain a folder path | Medium | Fixed |
| DT-046 | Windows device names accepted as upload names | Low | Fixed |
| DT-047 | Server script extension hidden before the real one (`shell.php.pdf`) | Medium | Fixed |
| DT-048 | Indirect PDF values are not resolved before they are judged | High | Fixed |
| DT-049 | Link checks compare spelling, not what the link opens | Medium | Fixed |
| DT-050 | The word `stream` in a comment or string blinds the raw PDF scan | Medium | Fixed |
| DT-051 | PDF constructs that load other files are not checked | Medium | Fixed |
| DT-052 | Compressed PDF objects outside the walk are not scanned | Medium | Fixed |
| DT-053 | Packages that Office and the scanner read differently | High | Fixed |
| DT-054 | Imported content (`altChunk`) is not inspected | High | Fixed |
| DT-055 | ActiveX controls, ribbon callbacks and auto-refreshing connections | Medium | Fixed |
| DT-056 | Targets of Word field codes are not checked | Medium | Fixed |
| DT-057 | Embedded OLE objects are searched for names instead of read | High | Fixed |
| DT-058 | Legacy Office files are judged by keywords | High | Fixed |
| DT-059 | Client file names with deceptive characters | Low | Fixed |
| DT-060 | The expected extension `.jpeg` refuses every file | Low | Fixed |
| DT-061 | PowerPoint encryption marker swapped | High | Fixed |
| DT-062 | A small PDF overflows the stack of the parser and ends the process | High | Fixed |
| DT-063 | A small PDF keeps the parser busy for minutes or fills the memory | High | Fixed |
| DT-064 | Damaged PDF files cause an exception instead of a verdict | Low | Fixed |
| DT-065 | Word field codes that Word reads differently hide DDE | High | Fixed |
| DT-066 | PDF objects with several values hide a link target | Medium | Fixed |

---

## Findings

### DT-001 — Integer overflow in custom pool `Rent` (`1 << 31`)
- Severity: Low
- CWE: CWE-190
- Location: src/DocuTrust/Core/Services/DoucTrustMemoryPool.cs:57 (`Rent`)
- Description: `GetBucketIndex` returns 30 for any size in (2^30, 2^31−1], and `1 << (bucketIndex + 1)` is `1 << 31` = `int.MinValue`. `new T[int.MinValue]` throws `OverflowException`. Sizes come from `(int)stream.Length` (DT-006), so any stream whose length is between 1 GiB and 2 GiB crashes the scan.
- Attack scenario / PoC: an `IFormFile` whose `Length` passes the 100 MB check but whose `OpenReadStream().Length` is 1.5 GiB (custom/streaming `IFormFile`) → `Rent(1_610_612_736)` → `OverflowException` → `DocuTrustValidationException` instead of a verdict.
- Fix: Deleted `DoucTrustMemoryPool`/`IMemoryPool`. Buffers come from `ArrayPool<byte>.Shared` via `PooledChunkReader`, which always rents a fixed 64 KB + overlap window, so allocation size no longer depends on any stream length.
- Regression test: OfficeLegacyScanTests.LegacyScan_StreamLengthOutsideIntRange_ReturnsVerdictWithoutOverflow (1.5 GiB and 3 GiB reported lengths)
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-002 — Custom pool `Return` accepts arrays of any length
- Severity: Low
- CWE: CWE-20
- Location: src/DocuTrust/Core/Services/DoucTrustMemoryPool.cs:61-77 (`Return`)
- Description: `Return` buckets by `Log2(length − 1)` without checking that the length equals the bucket's rent size (`2^(b+1)`). A 3-byte array lands in the 4-byte bucket and a later `Rent(4)` returns a 3-byte array. Callers then index past the end (`ReadAsync(buffer, 0, length)` throws). Latent today because only pool-created arrays are returned, but one wrong `Return` corrupts the shared static pool for every request.
- Attack scenario / PoC: not attacker-triggerable in v1.0.2; a maintenance bug would turn into cross-request failures.
- Fix: Custom pool removed; `ArrayPool<byte>.Shared` validates returned arrays itself. `PooledChunkReader` returns exactly the array it rented, once, in `finally`, and never assumes the rented length equals the requested length (all reads and copies use the explicit `capacity`).
- Regression test: BufferPoolTests.Assembly_HasNoCustomMemoryPool; BufferPoolTests.LegacyScan_RentsBoundedBuffers_ReturnsEachOnceCleared (the recording pool hands out oversized arrays and flags foreign returns)
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-003 — Pooled buffers holding file contents are never cleared (static pool)
- Severity: Low
- CWE: CWE-226
- Location: src/DocuTrust/Core/Services/DoucTrustMemoryPool.cs:61-66; DocuTrustOfficeScanner.cs:26, :323, :440
- Description: The pool is a `static` field shared by all scanner instances, and both call sites call `Return(buffer)` with the default `arrayClear = false`. Each request's raw upload bytes stay in pooled arrays for the life of the process and are handed to the next request. Verified: the next request only decodes `[0, bytesRead)`, so the old bytes are not returned in a result today. The lead "leaks to the next request" is therefore not directly observable, but the data remains in memory, crash dumps and heap dumps, and one off-by-one turns it into a cross-tenant disclosure.
- Attack scenario / PoC: process memory dump, or any future code path that uses `buffer.Length` instead of `bytesRead`.
- Fix: Every pooled buffer is returned with `clearArray: true` in a `finally` block (also on exceptions).
- Regression test: BufferPoolTests.LegacyScan_RentsBoundedBuffers_ReturnsEachOnceCleared; BufferPoolTests.LegacyTextExtraction_RentsBoundedBuffers_ReturnsEachOnceCleared; BufferPoolTests.LegacyScan_WhenStreamThrows_StillReturnsBufferCleared
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-004 — Custom pool retains up to ~12.8 GB of LOH arrays (memory DoS)
- Severity: High
- CWE: CWE-770, CWE-401
- Location: src/DocuTrust/Core/Services/DoucTrustMemoryPool.cs:11, :57, :71-76; DocuTrustOfficeScanner.cs:283, :418
- Description: The pool rents whole-file arrays rounded up to the next power of two (a 65 MB file gets a 128 MB array) and keeps up to 50 arrays per bucket forever (no trimming, no GC pressure callback). Buckets up to 2^27 can fill: 50 × (2 + 4 + … + 128 MB) ≈ 12.8 GB of permanently rooted Large Object Heap memory.
- Attack scenario / PoC: 50 concurrent uploads of ~65–100 MB legacy (`D0 CF 11 E0`) files to an endpoint that calls the Office scanner → each rents a 128 MB array → all 50 are returned to the static pool → 6.4 GB retained after the requests finish. Repeat for smaller sizes to fill the other buckets. Even with Kestrel's default 30 MB body limit, ~3.2 GB can be pinned.
- Fix: Whole-file arrays replaced by bounded streaming: one 64 KB (+ keyword overlap, < 80 KB) buffer per scan from `ArrayPool<byte>.Shared`, which is size-bucketed, per-core and trimmed under memory pressure. Nothing is allocated in proportion to the file size.
- Regression test: BufferPoolTests.LegacyScan_RentsBoundedBuffers_ReturnsEachOnceCleared (5 MB file, asserts max rent <= 80 KB)
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-005 — Non-atomic bucket count check-then-add in custom pool
- Severity: Low
- CWE: CWE-362
- Location: src/DocuTrust/Core/Services/DoucTrustMemoryPool.cs:49-52, :71-76
- Description: `Volatile.Read(count) < Max` followed by `Add` then `Interlocked.Increment`, and `TryTake` followed by `Interlocked.Decrement`, are separate operations. Under concurrency the counts drift from the real bag sizes, so the 50-array cap in DT-004 is not a real cap.
- Attack scenario / PoC: concurrent returns overshoot the cap; amplifies DT-004.
- Fix: Custom pool removed; `ArrayPool<byte>.Shared` is thread-safe. No DocuTrust-owned shared mutable state remains.
- Regression test: BufferPoolTests.Assembly_HasNoCustomMemoryPool
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-006 — `(int)stream.Length` narrowing cast; trusts stream length over size check
- Severity: Medium
- CWE: CWE-197, CWE-681
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:281 (`ScanLegacyOfficeAsync`), :417 (`ExtractLegacyTextAsync`)
- Description: The size gate checks `IFormFile.Length`, but the allocation uses `(int)stream.Length`. For lengths ≥ 2^31 the cast wraps to a negative value (`ArgumentOutOfRangeException`), and between 2^30 and 2^31 it hits DT-001. The two lengths can differ for non-`FormFile` implementations, so the 100 MB limit does not bound the allocation.
- Attack scenario / PoC: `IFormFile` with `Length = 10` and a stream reporting 3 GiB → negative rent size → exception; or 1.5 GiB → `OverflowException`.
- Fix: No cast and no use of `stream.Length`. The legacy scan and legacy text extraction count the bytes actually read and fail closed (`IsClean = false`) once `FileSize.MaxFileSizeBytes` is exceeded, whatever `IFormFile.Length` claims.
- Regression test: OfficeLegacyScanTests.LegacyScan_StreamLengthOutsideIntRange_ReturnsVerdictWithoutOverflow; OfficeLegacyScanTests.LegacyScan_StreamLongerThanDeclaredLength_FailsClosed; OfficeLegacyScanTests.LegacyTextExtraction_ShortReads_ReadsEntireFile
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-007 — Single non-looped `ReadAsync` leaves the tail of legacy files unscanned
- Severity: Medium
- CWE: CWE-693 (root cause: short reads not handled, cf. CWE-252)
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:290 (`ScanLegacyOfficeAsync`), :424 (`ExtractLegacyTextAsync`), :42 and :77 (header reads); DocuTrustPdfScanner.cs:147 (header read)
- Description: `Stream.ReadAsync` may return fewer bytes than requested. Only the first read is scanned, so the rest of the file is never searched for macro indicators, and the result is `IsClean = true`.
- Attack scenario / PoC: any `IFormFile` whose stream returns data in pieces (network/streaming implementations) with the VBA indicators placed after the first returned block → legacy scan reports *"Legacy heuristics passed."*.
- Fix: `PooledChunkReader` loops `ReadAsync` until each window is full or the stream ends. Header reads in both scanners use `ReadAtLeastAsync(header, header.Length, throwOnEndOfStream: false)`.
- Regression test: OfficeLegacyScanTests.LegacyScan_ShortReads_ScansEntireFile; OfficeLegacyScanTests.LegacyScan_HeaderDeliveredOneByteAtATime_IsRecognised; OfficeLegacyScanTests.LegacyTextExtraction_ShortReads_ReadsEntireFile; DocuTrustPdfScannerTests.ScanFileContentAsync_HeaderDeliveredInSmallReads_IsRecognised
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-008 — Whole-file string decoding (≈3× memory); UTF-16 only at even offsets; `Ole10Native` check dead
- Severity: Medium
- CWE: CWE-400, CWE-693
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:293-319 (`ScanLegacyOfficeAsync`)
- Description: (1) The whole file is decoded into an ASCII string and a UTF-16 string: about 3× the file size in LOH allocations per request (a 100 MB file costs ~300 MB). (2) `Encoding.Unicode.GetString` decodes from offset 0 only, so a UTF-16LE keyword starting at an odd byte offset is invisible. (3) `"\x01Ole10Native"` is searched only in the ASCII view, but OLE stream names are stored UTF-16LE in the CFB directory, so the embedded-OLE check never matches.
- Attack scenario / PoC: a CFB file whose UTF-16LE `AutoOpen` starts at an odd offset → clean. A legacy document with an OLE Package (`\x01Ole10Native`) → clean.
- Fix: New `KeywordSet` matches keywords case-insensitively directly in the raw bytes, both as ASCII and as UTF-16LE at every byte offset (both alignments), with a vectorised first-byte search. No strings are materialised. `\u0001Ole10Native` is part of the set, so its UTF-16 directory name is now found. Windows carry `longest pattern - 1` bytes of overlap so boundary-spanning keywords are found.
- Regression test: OfficeLegacyScanTests.LegacyScan_Utf16KeywordAtOddOffset_IsDetected; OfficeLegacyScanTests.LegacyScan_Ole10NativeDirectoryName_IsDetected; OfficeLegacyScanTests.LegacyScan_KeywordAcrossChunkBoundary_IsDetected (4 cases); OfficeLegacyScanTests.LegacyScan_CleanFile_IsClean
- Status: Fixed
- Commit: `26e10fa` (Phase 1 commit, shared with DT-001..DT-008)

### DT-009 — Zip bomb: no total budget, no ratio limit, CD read before count check, extraction unchecked
- Severity: High
- CWE: CWE-409
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:105-126 (`ScanModernOffice`), :329-409 (`ExtractModernText`)
- Description: The lead says the per-entry check relies on the attacker-declared `entry.Length`. Verified: on .NET 8 `ZipArchive` stops inflating at the declared size, so the declared value is an upper bound and the per-entry 20 MB check is effective. The following gaps remain: (1) no total uncompressed budget: 5,000 entries × 20 MB = 100 GB of inflation/XML parsing is allowed, and the DDE/relationship passes parse every `.rels`, header and footer; (2) no compression-ratio limit (a 20 MB run of zeros compresses to ~20 KB); (3) `zip.Entries.Count` materialises the whole central directory before the 5,000-entry check (millions of `ZipArchiveEntry` objects from a 100 MB file); (4) `GetPageAsync` → `ExtractModernText` performs **no** entry checks and loads `Body.InnerText` through the DOM, so a 2 GB `document.xml` compressed to ~2 MB exhausts memory; (5) nested packages in `embeddings/` are not inspected.
- Attack scenario / PoC: a `.docx` whose `word/document.xml` inflates to hundreds of MB, sent to text extraction → OOM. Or many 19 MB zero-filled parts → minutes of CPU per request.
- Fix: New first pass `OfficePackageInspector` streams **every** entry through `BoundedReadStream`, which counts the bytes actually inflated and throws as soon as (a) a part exceeds `MaxPartSizeBytes`, (b) the package exceeds the new shared budget `FileSize.MaxTotalUncompressedBytes` (256 MB), or (c) a part larger than 1 MB exceeds a 100:1 compression ratio. `ZipPreflight` counts central-directory records with fixed-size reads (ZIP64 aware, same walk rule as `ZipArchive`) and rejects more than 5,000 before `ZipArchive` allocates entries. Corrupt deflate data fails closed. Text extraction runs the same pass before the SDK touches a part. Point (5), nested packages, is handled in DT-011.
- Regression test: OfficeZipBombTests.ModernScan_HighlyCompressedPart_FailsClosed; OfficeZipBombTests.ModernScan_TotalDecompressedBudgetExceeded_FailsClosed; OfficeZipBombTests.ModernScan_TooManyEntries_FailsClosed; OfficeZipBombTests.ModernScan_CentralDirectoryLargerThanDeclared_FailsClosedWithoutThrowing; OfficeZipBombTests.TextExtraction_OversizedPart_FailsClosedBeforeDomLoad; OfficeZipBombTests.TextExtraction_HighlyCompressedPart_FailsClosed; OfficeZipBombTests.ModernScan_LargeOrdinaryDocument_IsClean (no false positive)
- Status: Fixed
- Commit: `84d6520`

### DT-010 — Macro detection relies on the part name `vbaProject.bin` only
- Severity: High
- CWE: CWE-184
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:116-117 (`ScanModernOffice`)
- Description: Office locates the VBA project through the `…/relationships/vbaProject` relationship and the `application/vnd.ms-office.vbaProject` content type, not through the file name. Not checked: renamed VBA parts, `macroEnabled` main content types, `vbaData.xml` (`wordVbaData`), Excel 4.0/XLM macro sheets (`xl/macrosheets/`, `xlMacrosheet`/`xlIntlMacrosheet` relationships, `application/vnd.ms-excel.macrosheet+xml`).
- Attack scenario / PoC: rename `word/vbaProject.bin` to `word/data.bin` and update the relationship target → *"Word document is clean."*. An `.xlsm` whose only payload is an XLM macro sheet → clean.
- Fix: The first pass now flags (a) any content type in `[Content_Types].xml` containing `macroEnabled`, `vbaProject`, `vbaData` (VBA) or `macrosheet` (XLM, incl. `intlmacrosheet`); (b) relationships of type `…/vbaProject`, `…/vbaProjectSignature`, `…/wordVbaData`, `…/xlMacrosheet`, `…/xlIntlMacrosheet` in **every** `.rels` part (case-insensitive); (c) parts named `vbaProject.bin`, `vbaProjectSignature.bin`, `vbaData.xml` or located under `macrosheets/`. Content sniffing of renamed OLE/VBA blobs is added with DT-011.
- Regression test: OfficeMacroDetectionTests (9 tests: literal name, renamed part via relationship, via content type, macro-enabled main type, vbaData by name and by relationship, XLM macro sheet by path, relationship and content type)
- Status: Fixed
- Commit: `a4a0105`

### DT-011 — Embedded payload detection: case-sensitive, incomplete list, no content sniffing, OLE/nested not inspected
- Severity: High
- CWE: CWE-184
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:21-24, :119-124 (`ScanModernOffice`)
- Description: (1) `entry.FullName.Contains("embeddings/")` is case-sensitive (`word/Embeddings/x.exe` passes) and ignores executables stored elsewhere in the package. (2) The extension block-list misses `.hta .lnk .cmd .msi .dll .cpl .pif .reg .iso .scf .sct .chm .xll`, macro-enabled Office types and more. (3) Detection is by extension only: `payload.dat` containing a PE (`MZ`) passes. (4) `oleObject*.bin` (OLE Package / `Ole10Native` carriers, Equation Editor `Equation Native` streams, embedded legacy documents with VBA) are not inspected. (5) Embedded OOXML packages (`.docm` inside `.docx`) are not inspected.
- Attack scenario / PoC: `word/embeddings/oleObject1.bin` = OLE Package wrapping `invoice.exe` → clean.
- Fix: (1) Extension check applies to every part, case-insensitively, after trimming trailing dots/spaces (Windows ignores them). (2) The block-list now covers PE/driver types, installers (`.msi .msix .appx …`), scripts (`.cmd .wsc .ps1/.psm1 .sh …`), `.hta .sct .chm .jar .reg .inf .scf .lnk .url`, shell/search connectors, disk images (`.iso .img .vhd(x)`), `.cab`, `.xll` and all macro-enabled Office types. (3) Every part is classified by its first bytes: PE (`MZ`), ELF, Mach-O/fat/Java class, and Windows shortcut headers are rejected whatever the name. (4) Embedded OLE/CFB blobs (`oleObject*.bin`, embedded `.doc/.xls`) are scanned (ASCII + UTF-16LE) for VBA storages, OLE Package (`\u0001Ole10Native`) and Equation Editor (`Equation Native`) streams. (5) Embedded ZIP/OOXML parts are copied (bounded) and inspected recursively with the same rules and the shared budget, up to `FileSize.MaxNestedPackageDepth` (3); deeper nesting fails closed. The nested copy uses `PooledChunkReader`, not `Stream.CopyToAsync`, whose pooled buffer would go back to the shared pool uncleared.
- Regression test: OfficeEmbeddedPayloadTests (24 cases: capitalised folder, payload outside embeddings, 13 newly blocked extensions incl. trailing dot, PE and ELF headers behind innocent names, OLE Package, Equation Editor, embedded legacy doc with VBA, nested macro-enabled package, payload in plain embedded ZIP, nesting depth, benign embedded workbook/OLE object stays clean)
- Status: Fixed
- Commit: `0b491d8`

### DT-012 — DDE detection gaps and fail-open `catch {}`
- Severity: High
- CWE: CWE-184, CWE-636
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:184-193 (`InspectWord`), :219-250 (`PartContainsDDE`)
- Description: (1) `Contains("DDE")` is case-sensitive, but Word accepts `ddeauto`. (2) `w:fldSimple/@w:instr` is ignored. (3) Each `w:instrText` is checked alone, so `DD` + `EAUTO` split across runs passes. (4) Only main/header/footer parts are scanned; footnotes, endnotes, comments and glossary are not. (5) `catch { }` returns false on any parse error (fail-open). (6) Excel DDE (`externalLinks/*.xml` `<ddeLink>`, `=cmd|'/c …'!A0` formulas) is not checked.
- Attack scenario / PoC: `<w:fldSimple w:instr=" DDEAUTO c:\\windows\\system32\\cmd.exe &quot;/k calc&quot; "/>` → *"Word document is clean."*.
- Fix: New `OfficeXmlContentScanner` runs in the first pass over **every** XML part (decided by content type, extension or leading bytes, so a renamed part cannot hide markup). It rebuilds complex-field instructions across runs (`fldChar` begin/separate/end with nesting, `instrText`/`delInstrText`), reads `fldSimple/@instr`, and compares the field type case-insensitively against `DDE`/`DDEAUTO`. A field whose type is produced by a nested field (`QUOTE` character-code obfuscation) is flagged. Excel `ddeLink`/`oleLink` elements and formulas or defined names containing a DDE reference (`|` outside string literals and quoted sheet names) are flagged. Malformed XML or any DTD raises `XmlException` → not clean. The SDK-based `PartContainsDDE` and its `catch {}` were removed.
- Regression test: OfficeDdeDetectionTests (16 cases: complex field, `fldSimple`, lowercase, split runs, nested QUOTE type, footnotes/endnotes/comments/glossary, Excel `ddeLink`, Excel DDE formula, malformed part, DOCTYPE in body, ordinary fields/formulas stay clean)
- Status: Fixed
- Commit: `f61b14b`

### DT-013 — Relationship analysis gaps and exponential traversal
- Severity: High
- CWE: CWE-184, CWE-407
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:252-270 (`HasSuspiciousRelationships`)
- Description: (1) No visited set: shared parts are revisited once per incoming path, so a chain of parts each referenced twice costs 2^depth visits (CPU DoS). (2) Only `ExternalRelationships` are inspected, but the SDK puts hyperlinks in `HyperlinkRelationships`. (3) Protocol-handler targets (`ms-msdt:` Follina-style, `search-ms:`, `ms-word:`, …) and `//host/share` UNC targets are not flagged (`\\host\share` happens to parse as `file://` and is caught). (4) Remote `frame` and `subDocument` relationships (auto-loaded on open) are not flagged. (5) PowerPoint `ppaction://program` / `ppaction://macro` actions are not checked. (6) `Contains("..")` flags benign URLs and misses encoded traversal. (7) Depth overflow throws `SecurityException`, whose message is echoed (DT-016).
- Attack scenario / PoC: an external hyperlink relationship to `ms-msdt:/id PCWDiagnostic …`, or a slide with `<a:hlinkHover action="ppaction://program" r:id="rIdX"/>` → clean.
- Fix: Relationship analysis moved into the single first pass, which parses each `.rels` part exactly once (no SDK recursion, no revisiting, so the exponential traversal is gone; the `SecurityException` depth guard is removed). Every relationship (not only `ExternalRelationships`) is checked: external `attachedTemplate`/`frame`/`subDocument` (remote templates/frames, CVE-2021-40444 class), external `oleObject`, UNC targets (`\\host\share`, `//host/share`), and any external scheme outside {http, https, mailto} — covering `ms-msdt:` (Follina), `search-ms:`, `ms-word:`, `file:`, `mhtml:`, `its:`, etc. PowerPoint `ppaction://program` and `ppaction://macro` actions are detected by the XML content scanner on `hlinkClick`/`hlinkHover`/`hlinkMouseOver`/`cNvPr`.
- Regression test: OfficeRelationshipTests (12 cases: remote template/frame/subdocument, UNC hyperlink, 6 protocol-handler schemes, external OLE, ppaction run-program, heavily cross-referenced parts complete quickly, ordinary http/mailto/internal rels stay clean)
- Status: Fixed
- Commit: `c395deb`

### DT-014 — Every OOXML package is inspected as Word (Excel/PowerPoint branches dead)
- Severity: Low
- CWE: CWE-670
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:138-169 (`ScanModernOffice`)
- Description: `WordprocessingDocument.Open` succeeds on spreadsheet and presentation packages, so `InspectExcel`/`InspectPowerPoint` never run and type-specific checks would be skipped. Verified: an `.xlsx` is reported as *"Word document is clean."*. Also only `InvalidDataException` falls through to the next type, so any other open failure aborts the chain.
- Attack scenario / PoC: any workbook/presentation; impact today is wrong classification plus Word-only checks running on a workbook.
- Fix: The first pass parses `[Content_Types].xml` and `_rels/.rels` with a DTD-prohibiting reader (`SafeXml`), resolves the main part (root `officeDocument` relationship, transitional or strict) and its content type (Override, then Default), and derives the document kind. The scanner then opens only that SDK type; any failure is fail-closed. Packages without content types or root relationships, or with an unrecognised main content type, are rejected. Text extraction uses the same kind.
- Regression test: OfficeModernScanTests.ModernScan_Workbook_IsInspectedAsExcel; OfficeModernScanTests.ModernScan_Presentation_IsInspectedAsPowerPoint; OfficeModernScanTests.ModernScan_UnrecognisedMainContentType_FailsClosed; OfficeModernScanTests.ModernScan_PlainZipWithoutContentTypes_FailsClosed; OfficeModernScanTests.TextExtraction_Workbook_ReturnsCellText; OfficeModernScanTests.TextExtraction_Presentation_ReturnsSlideText
- Status: Fixed
- Commit: `12b4262`

### DT-015 — Encrypted Office documents (legacy and CFB-wrapped OOXML) reported clean
- Severity: High
- CWE: CWE-636
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:80-83, :272-327 (`ScanLegacyOfficeAsync`)
- Description: Password-protected `.docx/.xlsx/.pptx` are CFB containers (`EncryptionInfo` + `EncryptedPackage`), so they take the legacy keyword path. Their content is ciphertext, no keyword matches, and the result is `IsClean = true`, `IsEncrypted = false`. RC4/CryptoAPI-encrypted `.doc` (`fEncrypted` FIB flag), `.xls` (`FILEPASS` record) and `.ppt` (`EncryptedSummary`) behave the same.
- Attack scenario / PoC: password-protect a macro-enabled `.docm` and upload it; the victim is given the password in the lure → *"Legacy heuristics passed."*.
- Fix: New bounded `CompoundFileInspector` (BCL only) parses the CFB header, FAT/DIFAT, directory and mini stream and reports `Encrypted` for: encrypted OOXML (`EncryptionInfo`/`EncryptedPackage` streams), Word `FibBase.fEncrypted`, an Excel `FILEPASS` record after `BOF`, and a PowerPoint `CurrentUserAtom.headerToken` (the value used here was wrong, see DT-061). Every sector/directory chain uses a visited set and a hard iteration cap; any structural oddity yields `Unreadable` and the raw heuristic scan still runs. Encrypted files return `IsClean = false`, `IsEncrypted = true`, `IsScanned = false`. For non-seekable streams, and for OLE objects embedded in OOXML, the `EncryptedPackage`/`EncryptionInfo` stream names are matched by the keyword scanner (UTF-16LE). Follow-up: stream chains are read only up to the prefix that is inspected (16 bytes / 4 KB / 64 bytes) instead of being materialised whole. The loop guards were reviewed but deliberately not exercised with crafted cyclic files (see Residual risks).
- Regression test: OfficeEncryptionTests (10 cases: password-protected OOXML on seekable and non-seekable streams; encrypted .doc/.xls/.ppt; unencrypted .doc/.xls/.ppt stay clean; embedded encrypted package inside a .docx). Fixtures are written by the test helper `CfbBuilder` (valid acyclic CFB v3). Follow-up: CompoundFileInspectorTests.Inspect_LargeWordStream_ReadsOnlyThePrefix; CompoundFileInspectorTests.Inspect_GarbageAfterMagic_IsUnreadableNotEncrypted.
- Status: Fixed
- Commit: `1ecb7e5`, `ba51033` (fix, then prefix-only follow-up)

### DT-016 — Office results echo `ex.Message` and ZIP entry names (disclosure, log injection)
- Severity: Medium
- CWE: CWE-209, CWE-117
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:114, :123, :177, :406
- Description: `Message` embeds `entry.FullName` (attacker-controlled: may contain CR/LF, control characters, or misleading text) and raw `ex.Message` from System.IO.Packaging / the OpenXML SDK (internal part URIs, parser details). Applications commonly log or return `Message`.
- Attack scenario / PoC: an entry named `word/embeddings/a.exe\r\n[INFO] scan ok` forges log lines; exception text discloses internals to API clients.
- Fix: All Office result messages are now constant text: ZIP entry names are never echoed (oversized part, dangerous extension) and exception messages are no longer interpolated (structural failure, text extraction failure). The only remaining interpolations embed DocuTrust's own constant keyword/threat strings. Exceptions are still available to the caller as `InnerException` of `DocuTrustValidationException` for server-side logging.
- Regression test: OfficeMessageSafetyTests.ModernScan_DangerousEntryNameWithLineBreaks_IsNotEchoed; OfficeMessageSafetyTests.ModernScan_OversizedEntryName_IsNotEchoed (both fail on the old code); OfficeMessageSafetyTests.ModernScan_StructuralFailure_DoesNotEchoExceptionText (guard: the packaging exception for this input happened not to contain the name, so it also passed before)
- Status: Fixed
- Commit: `3392825`

### DT-017 — Office `GetPageAsync` reports `IsClean = true` without scanning; swallows parse errors
- Severity: Medium
- CWE: CWE-636
- Location: src/DocuTrust/Core/Services/DocuTrustOfficeScanner.cs:29-62, :329-409, :411-444
- Description: Text extraction returns `IsClean = true` for any input. Macro-laden documents, non-Office binaries routed to the "legacy" path, and packages that no SDK type can open (`catch { }` everywhere, empty text) are all reported clean. Combined with DT-009 (no size checks), extraction is also the easiest DoS path.
- Attack scenario / PoC: `GetPageAsync` on a `.docm` with VBA → `IsClean = true`; on an `.exe` → `IsClean = true` with "strings".
- Fix: `GetPageAsync` now runs the complete scan (`ScanCoreAsync`, shared with `ScanFileContentAsync`) first and returns the scan verdict without text when the document is not clean, so `IsClean = true` from extraction always means scanned and clean. Inputs that are neither OLE/CFB nor OOXML are rejected instead of having bytes extracted as strings. OOXML text is streamed from the body parts with `SafeXml` (no DOM, no `InnerText`), in document order (`sheet`/`sldId` relationship ids), skipping non-worksheet sheets such as chartsheets instead of throwing. All `catch { }` blocks are gone: any parse error is fail-closed. Extraction is capped at `FileSize.MaxExtractedTextChars` (10 M chars) for OOXML and legacy files; exceeding it is fail-closed.
- Regression test: OfficeTextExtractionTests (7 cases: macro-enabled document and legacy macro indicator are not clean and return no text, non-Office binary fails closed, clean document returns text, OOXML and legacy text caps fail closed, workbook with a chartsheet still extracts worksheet text)
- Status: Fixed
- Commit: `7e888d3`

### DT-018 — Scanners reuse one stream with `Position` resets (non-seekable streams crash)
- Severity: Low
- CWE: CWE-754
- Location: DocuTrustOfficeScanner.cs:43, :78, :128, :146-162, :346-395; DocuTrustPdfScanner.cs:151
- Description: Each scanner opens one stream and rewinds it with `stream.Position = 0` between passes. With a non-seekable `OpenReadStream()` this throws `NotSupportedException`, and a failed parser can leave the stream in an undefined state for the next attempt.
- Attack scenario / PoC: custom streaming `IFormFile` → exception instead of a verdict.
- Fix: Every pass opens a fresh stream with `IFormFile.OpenReadStream()` (the header read, the legacy scan, the ZIP pass, each OpenXML SDK attempt, each text-extraction attempt, and the PDF header/parse passes). No `Position` resets remain. The ZIP pass needs random access and now fails closed (`IsClean = false`, `IsScanned = false`) on a non-seekable stream instead of throwing. Streams opened by the scanners are disposed by the scanners; the caller-owned `IFormFile` is never disposed.
- Regression test: OfficeModernScanTests.LegacyScan_NonSeekableStream_ReturnsVerdict; OfficeModernScanTests.ModernScan_NonSeekableStream_FailsClosedWithoutThrowing; OfficeModernScanTests.LegacyTextExtraction_NonSeekableStream_ReturnsText; DocuTrustPdfScannerTests.ScanFileContentAsync_NonSeekableStream_ReturnsVerdict
- Status: Fixed
- Commit: `89fb303`

### DT-019 — Undecryptable encrypted PDFs reported `IsClean = true`
- Severity: High
- CWE: CWE-636
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:162-165 (`CheckEncryptionAsync`), :24-25, :80-81
- Description: `PdfDocumentEncryptedException` produces `IsClean = true, IsEncrypted = true` and no content is scanned. `GetPageAsync` returns that result directly. Verified with a PDF carrying `/OpenAction` JavaScript and a `/Standard` handler with an unknown user password.
- Attack scenario / PoC: encrypt a malicious PDF with a user password, send the password in the phishing lure → `IsClean = true`.
- Fix: `PdfDocumentEncryptedException` now yields `IsClean = false`, `IsEncrypted = true`, `IsScanned = false` (consistent with encrypted Office files). PDFs that PdfPig can decrypt with an empty user password (owner-password-only, permissions-restricted) are still opened and scanned normally; see Breaking changes / Recommendations for rejecting those by policy.
- Regression test: PdfEncryptionTests.ScanFileContentAsync_UndecryptablePdf_IsNotClean; PdfEncryptionTests.GetPageAsync_UndecryptablePdf_IsNotClean
- Status: Fixed
- Commit: `e28959e`

### DT-020 — PDF action chain: depth limit fails open; `/Next` arrays ignored
- Severity: High
- CWE: CWE-636
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:213, :238-241 (`IsActionMalicious`)
- Description: Past `MaxNestingDepth` (15) the method returns `false` ("not malicious"). `/Next` may be a single action or an **array** of actions (ISO 32000-1 §12.6.2); an array resolves to `null` and is ignored. There is no visited set (cycles rely on the fail-open depth limit).
- Attack scenario / PoC: `/OpenAction << /S /GoTo /D [...] /Next [ 5 0 R ] >>` with object 5 a JavaScript action, or a chain of 16 `GoTo` actions ending in JavaScript → clean.
- Fix: `IsActionMalicious` is now iterative with an explicit stack and a visited set of indirect references. `/Next` is followed whether it is a single action or an array of actions. Exceeding `FileSize.MaxNestingDepth` or revisiting an object (a cycle) now returns malicious (fail closed) instead of `false`.
- Regression test: PdfActionChainTests.Scan_JavaScriptInNextArray_IsDetected; PdfActionChainTests.Scan_JavaScriptBeyondDepthLimit_FailsClosed; PdfActionChainTests.Scan_CyclicActionChain_FailsClosedAndTerminates; PdfActionChainTests.Scan_ShortBenignActionChain_IsClean (no false positive)
- Status: Fixed
- Commit: `ec7e1ea`

### DT-021 — PDF objects that are streams with declared `/Length` > 25 MB are skipped
- Severity: Medium
- CWE: CWE-636
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:318-324 (`ResolveToDictionary`)
- Description: When an indirect object is a stream whose dictionary declares `/Length` above 25 MB, `null` is returned and callers treat the object as benign. The check uses the attacker-declared length (PdfPig's lenient parser recovers the real end of stream), and the bytes are already loaded by `GetObject`, so the skip saves nothing.
- Attack scenario / PoC: `3 0 obj << /S /JavaScript /JS (…) /Length 99999999 >> stream … endstream` as the `/OpenAction` target → clean.
- Fix: `ResolveToDictionary` returns the stream dictionary whatever the declared `/Length` is. The skip saved nothing (PdfPig has already parsed the object when `GetObject` returns) and only made the object invisible to the checks.
- Regression test: PdfOversizedObjectTests.Scan_ActionStoredAsStreamWithHugeDeclaredLength_IsDetected
- Status: Fixed
- Commit: `022c589`

### DT-022 — Missing PDF action types, annotation subtypes, form-field `/AA`, URI schemes
- Severity: High
- CWE: CWE-184
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:218-236 (`IsActionMalicious`), :280-291 (`IsAnnotationListMalicious`), :297-306 (`IsAcroFormSuspicious`)
- Description: Not detected: `/URI` actions with `javascript:`, `file:`, UNC or other non-web schemes; `/SubmitForm`, `/GoToE`, `/Rendition`, `/RichMediaExecute`, `/Sound`, `/Movie`; a `/JS` key without `/S`; annotation subtypes `/RichMedia`, `/Screen`, `/Movie`, `/Sound`, `/3D`; AcroForm field `/AA` and `/A` (keystroke/format/calculate scripts on fields without widgets). Comparisons are case-sensitive.
- Attack scenario / PoC: `/AcroForm << /Fields [6 0 R] >>` with field 6 carrying `/AA << /C << /S /JavaScript /JS (…) >> >>` → clean; link annotation with `/A << /S /URI /URI (javascript:…) >>` → clean.
- Fix: New `PdfThreatRules.Inspect(DictionaryToken)` with case-insensitive name comparison and constant messages, applied to every action in the `/OpenAction` chain, every annotation (plus its `/A` chain) and every AcroForm field. Rules: keys `/JS` (also without `/S`), `/JavaScript`, `/AA`, `/XFA`, `/EmbeddedFiles`, `/EF`, `/RichMediaContent`, `/RichMediaSettings`; `/S` in {JavaScript, JS, Launch, GoToR, ImportData, GoToE, SubmitForm, Rendition, RichMediaExecute, Sound, Movie}; `/S /URI` whose target is not http/https/mailto/relative (`javascript:`, `file:`, `smb:`, drive letters, UNC `\\` or `//`; whitespace/control characters stripped first); `/Subtype` in {FileAttachment, RichMedia, Screen, Movie, Sound, 3D}; `/Type /EmbeddedFile`. AcroForm `/Fields` and their `/Kids` are walked iteratively with a visited set and limits (depth, 100 000 fields), so field `/AA` scripts are found without a widget.
- Regression test: PdfActionCoverageTests (23 cases: 6 dangerous URI targets, 8 action types incl. case variants, /JS without /S, 5 annotation subtypes, field /AA without widget, kid field /A, ordinary links/mailto/fields stay clean)
- Status: Fixed
- Commit: `021fadc`

### DT-023 — PDF objects off the hard-coded paths are never inspected; no raw-byte defense in depth
- Severity: Medium
- CWE: CWE-693
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:74-132 (`ScanFileContentAsync`)
- Description: Only the catalog `/OpenAction`, `/Names`, `/AA`, `/AcroForm` and page `/AA`/`/Annots` are checked. Actions reachable through outlines (bookmarks), named destinations, structure trees, nested annotation dictionaries (e.g. `/Parent`, `/Popup`) and objects that a different reader may resolve differently (unreferenced objects, earlier incremental-update revisions) are never examined. No raw-byte scan exists to catch what the parser did not surface.
- Attack scenario / PoC: an outline item `/A << /S /Launch /F (cmd.exe) >>` → clean; JavaScript in an older incremental-update revision.
- Fix: (1) New `PdfStructureWalker` visits every object reachable from the catalog (pages, annotations and their `/Popup`/`/Parent`, outlines, name trees, fields, optional content, objects in compressed object streams) and applies `PdfThreatRules` to each dictionary. It is iterative with a visited set, limits of 200 000 objects and 64 levels of inline nesting (exceeding either fails closed), skips subtrees that cannot carry actions (`/Contents`, `/Resources`, fonts, `/Metadata`, `/Thumb`, `/StructTreeRoot`), and treats a reference to an undefined object as null per ISO 32000-1 §7.3.10; any other parse error fails closed. It replaces the `GetPages()` loop, which also parsed every page content stream. (2) New `PdfRawScanner` runs before PdfPig: a byte-level tokenizer over the whole file (bounded by `MaxPdfSizeBytes` actual bytes) that decodes `#xx` escapes, compares names case-insensitively and skips stream bodies (KMP match for `endstream`). It flags `/JavaScript /JS /Launch /EmbeddedFile(s) /EF /FileAttachment /RichMedia* /XFA /AA /ImportData /GoToE /GoToR /SubmitForm /Rendition /Sound /Movie /Screen /3D`, so unreferenced objects and earlier incremental-update revisions are covered, and hostile files never reach the parser. `/OpenAction` is deliberately **not** a raw keyword: it is the normal "open at page/zoom" mechanism in benign PDFs (e.g. every hyperref/LaTeX file), and its target is validated structurally.
- Regression test: PdfDeepInspectionTests.Scan_OutlineLaunchActionInObjectStream_IsDetectedStructurally; PdfDeepInspectionTests.Scan_AnnotationPopupWithJavaScriptInObjectStream_IsDetectedStructurally; PdfDeepInspectionTests.Scan_UnreferencedObjectWithEscapedJavaScript_IsDetectedByRawScan; PdfDeepInspectionTests.Scan_DanglingReferenceAndNamesInsideStreams_AreClean and Scan_CleanObjectStreamDocument_IsClean (no false positives)
- Status: Fixed
- Commit: `f00413e`

### DT-024 — `#xx`-escaped PDF names bypass structural checks
- Severity: Info
- CWE: CWE-180
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs (all `NameToken` comparisons)
- Description: Lead: `/J#61vaScript` would not equal `JavaScript`. Probe result: PdfPig decodes `#xx` escapes while tokenising (`NameToken.Data == "JavaScript"`), and the existing scanner already flags such a file. The raw-byte scan added for DT-023 must decode escapes itself.
- Attack scenario / PoC: `/S /J#61vaScript` → detected at baseline.
- Fix: No code change for the structural path: PdfPig decodes `#xx` escapes while tokenising, so `/S /J#61vaScript` is seen as `JavaScript` (probe and regression test, which also passes on the pre-audit code). The new raw-byte scan (DT-023) decodes escapes itself, so escaped names are caught there too.
- Regression test: PdfDeepInspectionTests.Scan_EscapedJavaScriptNameInObjectStream_IsDetectedStructurally (structural path); PdfDeepInspectionTests.Scan_UnreferencedObjectWithEscapedJavaScript_IsDetectedByRawScan (raw path)
- Status: Not an issue
- Commit: `f00413e` (regression tests added with DT-023; no code change)

### DT-025 — PDF `GetPageAsync` reports `IsClean = true` without a threat scan; file parsed 2–3 times
- Severity: Medium
- CWE: CWE-636, CWE-400
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:18-72 (`GetPageAsync`), :79-84, :153
- Description: `GetPageAsync` checks only encryption and then returns `IsClean = true` together with the text, even for PDFs with JavaScript or `/Launch`. Both public methods parse the file twice (`CheckEncryptionAsync` + main parse), and the existing `GetPages()` loop in the scan parses every page's content stream just to read annotations.
- Attack scenario / PoC: `GetPageAsync(1, 1, maliciousPdf)` → `IsClean = true`.
- Fix: Both public methods now go through one `ScanCoreAsync`: a single raw pass (size, `%PDF-` header and dangerous names; the header check is folded into the first 64 KB window), then exactly **one** `PdfDocument.Open`, the structural checks, and — for `GetPageAsync` only — text extraction from the same parsed document. A PDF that is not clean is returned as the scan verdict with no text, so `IsClean = true` from extraction always means scanned and clean. `CheckEncryptionAsync` (the extra parse) is gone, and the scan no longer calls `GetPages()` (which parsed every page content stream just to read annotations). `IsEncrypted` now reports `pdf.IsEncrypted` for PDFs PdfPig could decrypt (previously always `false`).
- Regression test: PdfTextExtractionTests.GetPage_PdfWithJavaScript_IsNotCleanAndReturnsNoText; PdfTextExtractionTests.GetPage_ThreatOnlyVisibleStructurally_IsNotClean; PdfTextExtractionTests.GetPage_OpensTheUploadAtMostTwice (was 3 opens / 2 parses); PdfTextExtractionTests.GetPage_CleanPdf_ReturnsTextAndIsClean
- Status: Fixed
- Commit: `d69e0e4`

### DT-026 — No PDF page-count, glyph or extracted-text limits
- Severity: Medium
- CWE: CWE-770
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:30-46, :53-61 (`GetPageAsync`)
- Description: All pages are extracted into one `StringBuilder` without a page cap, a per-page glyph cap (nearest-neighbour word extraction is super-linear) or a total-character cap.
- Attack scenario / PoC: a 150 MB PDF with tens of thousands of pages, or one page with millions of glyphs → CPU/memory exhaustion.
- Fix: New `PdfScanLimits` (defaults in `FileSize`): whole-document extraction refuses PDFs with more than `MaxPdfPages` (5 000) pages; any extracted page with more than `MaxPdfLettersPerPage` (500 000) glyphs is refused before nearest-neighbour word extraction; total extracted text is capped at `MaxExtractedTextChars` (10 M chars). The structural walk is capped at `MaxPdfObjects` (200 000). All limits fail closed (`IsClean = false`, no text).
- Regression test: PdfExtractionLimitTests.GetPage_AllPagesBeyondPageLimit_FailsClosed; PdfExtractionLimitTests.GetPage_PageBeyondGlyphLimit_FailsClosed (single page and all pages); PdfExtractionLimitTests.GetPage_TextBeyondCharacterLimit_FailsClosed (single page and all pages); PdfExtractionLimitTests.Scan_ObjectGraphBeyondLimit_FailsClosed; PdfExtractionLimitTests.GetPage_WithinDefaultLimits_IsClean
- Status: Fixed
- Commit: `902920a`

### DT-027 — PDF/ZIP polyglots not detected
- Severity: Low
- CWE: CWE-693
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs (no check)
- Description: A valid PDF with a ZIP archive appended (or embedded between objects) passes as a clean PDF. The same bytes open as a ZIP/JAR/OOXML package in other consumers (ZIP readers locate the end-of-central-directory record from the end of the file).
- Attack scenario / PoC: `cat clean.pdf payload.zip > upload.pdf` → clean PDF; a downstream service or user opens it as an archive.
- Fix: The raw PDF scanner tracks the last four bytes outside stream bodies and flags a ZIP local-file header (`PK\x03\x04`) or end-of-central-directory record (`PK\x05\x06`) there. Inside stream bodies such bytes are treated as ordinary (often compressed) data, which keeps false positives low.
- Regression test: PdfPolyglotTests.Scan_ZipAppendedAfterEof_IsDetected; PdfPolyglotTests.Scan_ZipSignatureInsideStreamBody_IsClean (no false positive)
- Status: Fixed
- Commit: `078afbf`

### DT-028 — PdfPig 0.1.14 has known infinite-recursion (stack overflow) bugs
- Severity: High
- CWE: CWE-674, CWE-1395
- Location: src/DocuTrust/DocuTrust.csproj:33 (`PdfPig 0.1.14`)
- Description: PdfPig 0.1.15 and 0.1.16 fix unbounded recursion in composite-glyph parsing (#1237, #1347), colour-space resolution (#1354) and CMap parsing (#1394), and add a stack-depth guard for nested objects. In .NET a `StackOverflowException` cannot be caught: one hostile PDF terminates the whole ASP.NET Core process.
- Attack scenario / PoC: upload a PDF with a self-referencing composite glyph or colour space → host process crash (repeatable DoS).
- Fix: Upgraded `PdfPig` 0.1.14 → 0.1.16 in the library and the test project. 0.1.16 adds nullable annotations, so three `TryGet` call sites were adapted (no behaviour change). Not reproduced in-house (crafting a host-crashing PDF is out of scope); the guard is a version check on the resolved runtime assembly. Remaining stack-overflow risk in third-party parsers is documented under Residual risks.
- Regression test: DependencyVersionTests.PdfPig_ResolvedVersion_IncludesRecursionFixes
- Status: Fixed
- Commit: `991843b`

### DT-029 — Empty `expectedExtension` makes `ValidateFileAsync` accept any type, including executables
- Severity: High
- CWE: CWE-434
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs:224-246 (`ValidateFileAsync`)
- Description: With `expectedExtension` null/empty, any recognised format (PE executable, ELF, MSI, JAR, …) returns `IsValid = true`. The other two validation methods throw for the same input, so the behaviour is inconsistent and fails open.
- Attack scenario / PoC: an application that passes an optional/empty "expected type" from configuration accepts `malware.exe` as valid.
- Fix: `ValidateFileAsync` now returns `IsValid = false` when `expectedExtension` is null, empty, whitespace or `.`, with message *an expected extension is required*. `ActualMimeType`/`ActualExtension` are still populated, so callers that used the empty value for detection keep the information. No signature change; behaviour change listed under Breaking changes.
- Regression test: ValidatorTests.ValidateFileAsync_WithoutExpectedExtension_FailsClosed ("", null, whitespace, "."); ValidatorTests.ValidateFileAsync_WithoutExpectedExtension_StillReportsDetectedType
- Status: Fixed
- Commit: `145e0a8`

### DT-030 — Client filename extension ignored (double extensions, docs claim otherwise)
- Severity: Medium
- CWE: CWE-434
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs:203-292 (`ValidateFileAsync`); docs/getting-started.md ("This checks both the extension AND the magic bytes")
- Description: Only magic bytes are compared with `expectedExtension`; `IFormFile.FileName` is never checked. Applications that store files under the client-supplied name end up with `report.pdf.html` / `x.pdf.exe` / `x.html` files whose bytes are a valid PDF, which leads to stored XSS or execution depending on the serving stack.
- Attack scenario / PoC: upload `<valid PDF bytes>` named `invoice.html` with `expectedExtension = ".pdf"` → `IsValid = true`.
- Fix: After the magic bytes match, `ValidateFileAsync` checks `IFormFile.FileName`: only the last path segment is used (old browsers send full client paths); control characters (incl. NUL) and `:` (NTFS alternate data streams such as `evil.asp:.pdf`) are rejected; trailing dots/spaces are trimmed as Windows does; if an extension remains it must equal the expected one, case-insensitively, with alias groups (jpg/jpeg/jpe/jfif, tif/tiff, htm/html, mpg/mpeg). Names without an extension (e.g. `blob` from browser `FormData`) are accepted. Failure messages are constant (the name is not echoed). The path and stream APIs are unchanged (no client name).
- Regression test: ValidatorTests.ValidateFileAsync_ClientNameClaimsAnotherType_IsInvalid (7 names: .html, .pdf.exe, trailing dot, trailing space+dot, ADS colon, NUL, CR/LF); ValidatorTests.ValidateFileAsync_AcceptableClientName_IsValid (5 names incl. upper case, double extension ending in .pdf, no extension, Windows full path); ValidatorTests.ValidateFileAsync_ExtensionAlias_IsValid
- Status: Fixed
- Commit: `ae5454c`

### DT-031 — Validator has no size limit before container (ZIP/OLE) parsing
- Severity: Medium
- CWE: CWE-400
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs:42, :102, :165, :222
- Description: `FileFormatInspector` opens ZIP-based (OOXML) candidates with `ZipArchive` and OLE candidates with `OpenMcdf` to tell formats apart. None of the validation methods applies `FileSize.MaxFileSizeBytes`, so arbitrarily large containers (huge central directories, see DT-009) are parsed by a plain "check the type" call.
- Attack scenario / PoC: multi-GB ZIP with millions of central-directory entries passed to `ValidateFileStreamAsync`.
- Fix: All four validator methods now call `OversizedContainer` before `DetermineFileFormat`: when the length (max of `IFormFile.Length` and the stream length, or the file length for paths) exceeds `FileSize.MaxFileSizeBytes` and the header is a ZIP (`PK`) or OLE/CFB signature, validation returns `IsValid = false` without parsing. The limit deliberately applies only to the container formats that FileSignatures parses with ZipArchive/OpenMcdf; other formats are identified from their header and keep working at any size (e.g. large media). The caller's stream position is preserved by the check.
- Regression test: ValidatorTests.ValidateFileStreamAsync_OversizedZipContainer_IsRejectedBeforeParsing; ValidatorTests.ValidateFileAsync_OversizedOleContainer_IsRejectedBeforeParsing; ValidatorTests.ValidateFilePathAsync_OversizedZipContainer_IsRejectedBeforeParsing (sparse 200 MB file); ValidatorTests.ValidateFileStreamAsync_LargeNonContainer_IsStillValidated
- Status: Fixed
- Commit: `f5adb32`

### DT-032 — Validator leaves the caller's stream at a changed position
- Severity: Low
- CWE: CWE-664
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs:102 (`ValidateFileStreamAsync`)
- Description: Verified: the inspector seeks to 0, reads, and leaves the stream at 0 regardless of where the caller had positioned it. Callers that then save/forward the stream from their own position get wrong data.
- Attack scenario / PoC: functional integrity issue; a caller at offset N saves a different byte range than it validated.
- Fix: `ValidateFileStreamAsync` records the caller's position (seekable streams) and restores it in `finally`, on success, failure and exception. The stream is never disposed (verified: the inspector opens ZIP candidates with `leaveOpen`). Detection still inspects from offset 0, as before (documented behaviour: the whole stream is validated).
- Regression test: ValidatorTests.ValidateFileStreamAsync_RestoresCallerPositionAndKeepsStreamOpen (positions 0, 7, 100)
- Status: Fixed
- Commit: `2fd76d8`

### DT-033 — Validator exceptions embed the client filename and full path
- Severity: Low
- CWE: CWE-209, CWE-117
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs:82, :197, :288
- Description: `DocuTrustValidationException` messages contain `file.FileName` (attacker-controlled, may contain CR/LF) and full server paths. Exception messages are often logged verbatim or returned by default error handlers.
- Attack scenario / PoC: upload a malformed OLE file named `x\r\n2026-10-13 INFO user=admin login ok.doc` → forged log line; path disclosure via error pages.
- Fix: Exception messages are now constant: *Validation failed for the provided path.* / *...provided file.* / *...provided stream.*. The original exception stays available as `InnerException` for server-side logging. Note for consumers: BCL inner exceptions such as `FileNotFoundException` still contain the path, so log them, but do not return them to clients.
- Regression test: ValidatorTests.ValidateFileAsync_Failure_DoesNotEchoClientFileName (CR/LF + marker in the name); ValidatorTests.ValidateFilePathAsync_Failure_DoesNotEchoPath; ValidatorTests.GetFileTypeAsync_Failure_DoesNotEchoPath
- Status: Fixed
- Commit: `a4c1e62`

### DT-034 — Path APIs block forever on FIFOs/devices; no regular-file checks
- Severity: Medium
- CWE: CWE-400, CWE-22, CWE-59
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs:41 (`ValidateFilePathAsync`), :163 (`GetFileTypeAsync`)
- Description: `new FileStream(path, …)` on a FIFO blocks in `open(2)` until a writer appears (thread-pool starvation); character devices (`/dev/tty`) block on read. Directories produce exceptions that include the path. Path traversal, symlinks and UNC paths (Windows: NTLM authentication to a remote host) are the caller's responsibility but are not documented.
- Attack scenario / PoC: application validates a user-influenced path such as an upload staging name; a FIFO in that location hangs the request thread forever.
- Fix: `ValidateFilePathAsync` and `GetFileTypeAsync` now open paths through `OpenRegularFile`: symlinks are resolved to their final target; a missing target or a directory throws `DocuTrustValidationException` (unchanged behaviour, constant message); a zero-length target — which is what `stat` reports for FIFOs, character devices and most `/proc` entries — is rejected **before** `open(2)` with `IsValid = false`; after opening, a non-seekable stream is rejected. Symlinks to regular files keep working (k8s mounted secrets/config maps are symlinks). The trust boundary is documented in XML docs on `IDocuTrustFileValidator`: traversal and UNC (NTLM) are the caller's responsibility, symlinks are followed, FIFOs/devices are refused; `ValidateFileAsync` docs now state the expected extension is required and that validation is type identification, not content scanning. Residual TOCTOU (swap between `stat` and `open` by a local attacker) is listed under Residual risks.
- Regression test: ValidatorPathTests.PathValidation_Fifo_ReturnsWithoutBlocking (ValidateFilePathAsync and GetFileTypeAsync); ValidatorPathTests.PathValidation_SymlinkToFifo_ReturnsWithoutBlocking; ValidatorPathTests.PathValidation_SymlinkToRegularFile_IsValidated; ValidatorPathTests.PathValidation_EmptyFile_IsInvalid; ValidatorPathTests.PathValidation_Directory_Throws
- Status: Fixed
- Commit: `60ce77f`

### DT-035 — Vulnerable `OpenMcdf 3.1.0` (uncatchable infinite loops) reachable from uploads
- Severity: High
- CWE: CWE-835, CWE-1395
- Location: src/DocuTrust/DocuTrust.csproj:32 (`FileSignatures 7.0.0` → `OpenMcdf 3.1.0`)
- Description: CVE-2026-41511 / GHSA-jxpf-xq2m-q525 (fixed 3.1.3) and CVE-2026-45785 / GHSA-5qwm-7pvp-w988 (fixed 3.1.4): a CFB directory whose sibling links form a cycle makes enumeration/lookup loop forever without throwing. Verified that `ValidateFileAsync` drives `OpenMcdf` for any file with the OLE magic, so a few hundred bytes hang a request thread permanently.
- Attack scenario / PoC: upload a crafted `.doc` with a directory cycle repeatedly → thread-pool exhaustion.
- Fix: Upgraded `FileSignatures` 7.0.0 → 7.3.0 (no API changes; 7.1 bumped OpenMcdf to 3.1.3 and 7.2.1 to 3.1.4). `dotnet list package --vulnerable --include-transitive` is now clean for the library. Not reproduced in-house: the guard is a version check on the resolved runtime assembly.
- Regression test: DependencyVersionTests.OpenMcdf_ResolvedVersion_IncludesDirectoryCycleFixes; DependencyVersionTests.FileSignatures_ResolvedVersion_DependsOnPatchedOpenMcdf
- Status: Fixed
- Commit: `5ce7291`

### DT-036 — Vulnerable test-only transitive packages
- Severity: Low
- CWE: CWE-1395
- Location: tests/DocuTrust.UnitTests/DocuTrust.UnitTests.csproj:16 (`xunit 2.6.2` → `NETStandard.Library 1.6.1`)
- Description: `System.Net.Http 4.3.0` (GHSA-7jgj-8wvc-jh57) and `System.Text.RegularExpressions 4.3.0` (GHSA-cmhx-cq75-c4mj) are restored for the test project. Not shipped in the package, but they run on developer machines and CI and keep `--vulnerable` noisy.
- Attack scenario / PoC: n/a (test tooling).
- Fix: Upgraded `xunit` 2.6.2 → 2.9.3 and `xunit.runner.visualstudio` 2.5.4 → 2.8.2. xunit 2.9.x ships a netstandard2.0 asset without the `NETStandard.Library 1.6.1` dependency, so the vulnerable 4.3.0 packages are no longer restored and no new packages were added. `Microsoft.NET.Test.Sdk` was left at 17.8.0 (not vulnerable).
- Regression test: n/a at runtime (test tooling); enforced by the `dotnet list package --vulnerable` CI gate added for DT-038
- Status: Fixed
- Commit: `59e127e`

### DT-037 — `FileSize` constants use `int` arithmetic
- Severity: Info
- CWE: CWE-190
- Location: src/DocuTrust/Core/Constants/FileSize.cs:5-9
- Description: `100 * 1024 * 1024` is evaluated as `int` before widening. Verified reasoning: these are constant expressions, so raising one past 2,047 MB is a **compile-time** error (CS0220), not a silent runtime overflow. Maintenance hazard only.
- Attack scenario / PoC: none.
- Fix: All byte-size constants use `long` arithmetic (`100L * 1024 * 1024`, …); the new budget constants were written that way from the start. Values are unchanged. Not exploitable: as constant expressions an overflow would be a compile-time error (CS0220), never a silent runtime wrap.
- Regression test: FileSizeTests.SizeLimits_HaveDocumentedValues; FileSizeTests.ByteLimits_AreDeclaredAsLong
- Status: Fixed
- Commit: `0b286d2`

### DT-038 — CI never runs tests (and cannot read `.slnx` with SDK 8)
- Severity: Low
- CWE: CWE-1053 (process)
- Location: .github/workflows/build.yml:1-12
- Description: The workflow only restores and builds. `dotnet restore` at the root picks up `DocuTrust.slnx`, which the pinned SDK 8.0.x cannot read, so the build itself likely fails. No `dotnet test`, no vulnerable-package gate, no `permissions:` block (default token scope), and `actions/checkout@v3`/`setup-dotnet@v3` are deprecated (Node 16).
- Attack scenario / PoC: security regressions merge unnoticed.
- Fix: Workflow updated locally (not pushed): `permissions: contents: read`; `actions/checkout@v4` and `actions/setup-dotnet@v4`; restore/build/test target the test project explicitly (SDK 8 cannot read `.slnx`); `dotnet test` runs in Release (with `TreatWarningsAsErrors`); a final step fails the job when `dotnet list package --vulnerable --include-transitive` reports anything for the library or the tests (this also guards DT-035/DT-036 regressions). Pinning actions to commit SHAs is left as a recommendation.
- Regression test: n/a (CI configuration). Verified locally: YAML parses; restore, Release build (0 warnings), 223/223 tests and the vulnerable-package check all pass with the workflow's exact commands.
- Status: Fixed
- Commit: `5399160`

### DT-039 — No scan time limits
- Severity: Medium
- CWE: CWE-400
- Location: DocuTrustOfficeScanner.cs, DocuTrustPdfScanner.cs (public entry points)
- Description: Scans run until completion unless the caller passes a cancellable token. Pathological but in-limit inputs (deep relationship graphs, huge glyph counts, complex XML) can hold a request thread for minutes.
- Attack scenario / PoC: a handful of slow-to-parse uploads exhausts the thread pool.
- Fix: New `ScanTimeLimit.RunAsync` wraps all four scanner entry points in a token linked to the caller's, with a wall-clock budget (`FileSize.DefaultScanTimeout` = 2 min, configurable through the internal `OfficeScanLimits`/`PdfScanLimits.ScanTimeout`). When the budget expires the result is `IsClean = false`, `IsScanned = false`, *Scan time limit exceeded.*; the caller's own cancellation still throws `OperationCanceledException`. All stream reads, XML loops, ZIP loops and object walks observe the token. Limitation: a single synchronous PdfPig or OpenXML SDK call cannot be interrupted mid-call (see Residual risks).
- Regression test: ScanTimeoutTests.OfficeScan_BudgetExpired_FailsClosed; ScanTimeoutTests.PdfScan_BudgetExpired_FailsClosed; ScanTimeoutTests.SlowUpload_ExceedingBudget_FailsClosedInsteadOfHanging (300 ms budget vs ~13 s slow stream); ScanTimeoutTests.Scans_CallerCancellation_StillThrows; ScanTimeoutTests.Scans_WithinDefaultBudget_Complete
- Status: Fixed
- Commit: `77a718a`

### DT-040 — Content scanners are internal; public API only checks magic bytes
- Severity: Info
- CWE: CWE-1059 (documentation)
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs:15, DocuTrustOfficeScanner.cs:18, Extensions/DocuTrustExtensions.cs:20-21, README.md "Features"
- Description: `DocuTrustPdfScanner` and `DocuTrustOfficeScanner` are `internal`, so consumers cannot call them (the samples would not compile outside the assembly). `AddDocuTrust` registers them, but they cannot be resolved by type. The README advertises macro/DDE/JavaScript scanning, so consumers who call `IDocuTrustFileValidator` believe they get content scanning but only get magic-byte checks.
- Attack scenario / PoC: a consumer relies on `ValidateFileAsync(file, ".docx")` to block macro documents → macros are accepted.
- Fix: Not changed. Exposing the scanners is an API design decision (new public interface, options and result semantics) that the owner should make; it is additive and therefore non-breaking. Recommended shape: a public `IDocuTrustContentScanner` with `ScanAsync(IFormFile, CancellationToken)` returning `DocuTrustFileCheckResult`, registered by `AddDocuTrust`, plus a public options type for the limits in `FileSize`. Until then the README should state that `IDocuTrustFileValidator` identifies file types only. The XML docs of `ValidateFileAsync` now say so (DT-034).
- Regression test: n/a
- Status: Fixed in 1.3.0 by `IDocuTrustContentScanner` (tests: ContentScannerTests, commit `de2b84f`)
- Commit: `4f947ad` (log entry only; no code change)

### DT-041 — XML parsing: DTD/XXE settings
- Severity: Info
- CWE: CWE-611, CWE-776
- Location: DocuTrustOfficeScanner.cs:227-233 (`PartContainsDDE`); OpenXML SDK / System.IO.Packaging internal readers
- Description: Audited every XML load path. `PartContainsDDE` uses `DtdProcessing.Prohibit` + `XmlResolver = null`; System.IO.Packaging and the OpenXML SDK 3.x create readers with `DtdProcessing.Prohibit` (default on .NET Core) and no resolver. No `XmlDocument`/`XDocument` loads with DTDs exist. Expected verdict: not an issue; new XML readers added by this audit must keep the same settings.
- Attack scenario / PoC: `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>` in a part.
- Fix: No vulnerability at baseline: every reader DocuTrust created prohibited DTDs, and System.IO.Packaging / OpenXML SDK 3.x use `DtdProcessing.Prohibit` with no resolver on .NET 8, so no entity is ever resolved or expanded. (The *fail-open* handling of the resulting parse error was a real bug, fixed as DT-012.) All XML readers added during this audit go through `SafeXml.Create`: a fresh `XmlReaderSettings` per reader, `DtdProcessing.Prohibit`, `XmlResolver = null`, `MaxCharactersFromEntities = 0`. Any DTD is an `XmlException` and the part fails closed.
- Regression test: XmlSafetyTests.SafeXml_RejectsDocumentTypeDefinitions; XmlSafetyTests.SafeXml_RejectsEntityExpansion; XmlSafetyTests.OfficeScan_ExternalEntityInAnyXmlPart_FailsClosedWithoutResolving (body, .rels and [Content_Types].xml; the entity targets a real temp file whose content is never read)
- Status: Not an issue
- Commit: `2f30830` (tests only)

### DT-042 — Thread safety of shared instances (other than the pool)
- Severity: Info
- CWE: CWE-362
- Location: DocuTrustOfficeScanner.cs:21 (`MaliciousExts`), DocuTrustFileScanner.cs:14 (`_inspector`)
- Description: Reviewed all static/shared state. `MaliciousExts` is a static `HashSet` that is only read after type initialisation (safe for concurrent reads). `FileFormatInspector` holds a `readonly IEnumerable<FileFormat>` and no mutable state (verified by reflection), and `DocuTrustFileScanner` is registered scoped. The only shared mutable state is the custom pool (DT-003/DT-005).
- Attack scenario / PoC: none.
- Fix: No issue beyond the pool (fixed under DT-003/DT-005). After the audit the only static state is immutable lookup tables (`KeywordSet`s, extension/name sets, `PdfThreatRules` dictionaries, default limit objects with init-only properties); per-scan state (budgets, raw-scanner state, visited sets, buffers) is created per call; `XmlReaderSettings` is created per reader. `FileFormatInspector` holds only a `readonly` format list (checked by reflection).
- Regression test: ConcurrencyTests.SharedInstances_ConcurrentMixedInputs_EachGetsCorrectVerdict (200 concurrent calls on single instances of both scanners and the validator, mixed clean/malicious inputs)
- Status: Not an issue
- Commit: `92f45b7` (test only)

### DT-043 — PDF decompression bomb: compressed streams decoded without size limits
- Severity: High
- CWE: CWE-409 (Improper Handling of Highly Compressed Data), CWE-400
- Location: src/DocuTrust/Core/Services/DocuTrustPdfScanner.cs (`ScanCoreAsync`, `PdfDocument.Open` with default `ParsingOptions`)
- Description: PdfPig decodes every filtered stream (object streams, cross-reference streams, page content streams, fonts, chained filters such as `[/FlateDecode /FlateDecode]`) into one in-memory buffer, with no size, budget or ratio limit. The 150 MB file-size cap does not bound the decoded size: Flate reaches about 1000:1, so a 150 MB upload can demand about 150 GB. The Office scanner has had these limits since DT-009; the PDF scanner had none. The structural walk resolves objects inside object streams and text extraction parses content streams, so both scan paths decode attacker data.
- Attack scenario / PoC: a 1 MB PDF whose object stream (or page content stream) inflates to 1 GB of spaces. Before the fix, `ScanFileContentAsync` and `GetPageAsync` inflated the whole gigabyte and then reported the file as **clean** (`PdfDecompressionBombTests` failed 7 of 11 against the old code). A few concurrent uploads exhaust memory. RunLength (128:1) and LZW streams give the same result with different encodings.
- Fix: New `PdfDecodeLimiter`, a PdfPig `IFilterProvider` passed through `ParsingOptions.FilterProvider`, wraps every filter and measures the decoded size **before** PdfPig decodes: Flate is inflated into a reused 80 KB buffer and counted (both zlib framings, the larger count wins); LZW and RunLength are counted from their codes without producing output; ASCIIHex/ASCII85 use their fixed bounds. A stream is refused when it exceeds `FileSize.MaxPdfStreamBytes` (64 MB), when the document exceeds the shared 256 MB budget (`MaxTotalUncompressedBytes`), or when a stream over 1 MB exceeds 100:1 (the same ratio rule as Office). Bitmap codecs that allocate from attacker-supplied dimensions (CCITTFax, JBIG2) are never needed to scan or extract text and are refused. Each check runs per filter stage, so chained filters are bounded at every layer. The first violation is recorded, and the scanner checks it after `PdfDocument.Open`, after the structural walk and after text extraction, because PdfPig's lenient parser can swallow the exception and continue without the stream (which would hide its objects). A violation returns `IsClean = false` with a constant message. Limits are configurable through the internal `PdfScanLimits`.
- Regression test: PdfDecompressionBombTests.Scan_ObjectStreamBomb_FailsClosedWithoutInflating (1 GB bomb, allocation stays under 200 MB); PdfDecompressionBombTests.GetPage_ContentStreamBomb_FailsClosedWithoutInflating (single page and all pages); PdfDecompressionBombTests.GetPage_ChainedFlateBomb_FailsClosed; PdfDecompressionBombTests.GetPage_RunLengthBomb_FailsClosed; PdfDecompressionBombTests.Scan_TotalDecodedBudgetExceeded_FailsClosed; PdfDecompressionBombTests.Scan_ThreatInObjectStreamOverLimit_IsNotClean; PdfDecompressionBombTests.Scan_HighlyCompressedLargeStream_FailsClosed; PdfDecodeLimiterTests.Lzw_EstimateCoversActualOutput (the LZW count equals PdfPig's real output: a limit at the exact size passes, one byte less is refused); PdfDecodeLimiterTests.Lzw_Bomb_RefusedBeforeDecoding; PdfDecodeLimiterTests.Flate_ExactLimit_Passes_AndOneByteLess_IsRefused; PdfDecodeLimiterTests.BitmapCodecs_AreRefused; PdfDecodeLimiterTests.AfterViolation_EveryLaterDecodeIsRefused; no false positives: PdfDecompressionBombTests.GetPage_OrdinaryCompressedPdf_IsCleanAndExtractsText, GetPage_FlateCompressedObjectStream_IsClean, GetPage_ModestTextContentStream_IsClean (2 MB realistic content stream)
- Status: Fixed

### DT-044 — Validator lets ZipArchive load any number of directory records
- Severity: Medium
- CWE: CWE-400, CWE-770
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs (all four public methods)
- Description: FileSignatures opens every file that starts with `PK` as a `ZipArchive` to tell ZIP, DOCX, XLSX and
  so on apart. `ZipArchive` creates an entry object for every central-directory record before it does anything
  else. The 100 MB cap from DT-031 doesn't help much: a record can be 47 bytes.
- Attack scenario / PoC: an 89 MB file with 2 million empty records pointing at one local header. One
  `ValidateFileStreamAsync(stream, ".docx")` call took 3.4 s and allocated about 900 MB. A 30 MB upload (Kestrel's
  default limit) still costs around 300 MB per request.
- Fix: before format detection, the validator runs `ZipPreflight` (already used by the Office scanner) and refuses
  ZIPs with more than 65,535 records. A ZIP whose end-of-directory record can't be read is refused too; before, it
  came back as a valid `zip`.
- Regression test: ValidatorZipDirectoryTests (stream, IFormFile and both path methods; unreadable ZIP; 1,000-entry
  ZIP and a real DOCX still pass)
- Status: Fixed
- Commit: `359d67f`

### DT-045 — Client file name may contain a folder path
- Severity: Medium
- CWE: CWE-22, CWE-434
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs (`CheckClientFileName`)
- Description: only the part after the last `/` or `\` was checked, to allow the full paths old Internet Explorer
  versions sent. So `../../wwwroot/report.pdf`, `/etc/cron.d/report.pdf` and `\\host\share\report.pdf` passed.
  The README says not to use the client name, but plenty of apps do `Path.Combine(uploads, file.FileName)`, and a
  "valid" result makes that look safe. Names made only of dots and spaces (`..`, `. .`) also passed.
- Attack scenario / PoC: upload PDF bytes named `../../wwwroot/report.pdf` with `expectedExtension = ".pdf"` →
  `IsValid = true`.
- Fix: any `/` or `\` in the name fails validation, and so does a name that is empty after Windows trims trailing
  dots and spaces.
- Regression test: ValidatorFileNameTests.ClientNameWithFolderPath_IsInvalid;
  ValidatorFileNameTests.ClientNameThatIsOnlyDotsOrSpaces_IsInvalid
- Status: Fixed
- Commit: `d936350`

### DT-046 — Windows device names accepted as upload names
- Severity: Low
- CWE: CWE-67
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs (`CheckClientFileName`)
- Description: `CON.pdf`, `nul.pdf`, `COM1.pdf` and similar passed. Windows maps these to devices whatever the
  extension, so saving under that name writes to the device or hangs.
- Attack scenario / PoC: upload a PDF named `CON.pdf` to an app on Windows that keeps the client name.
- Fix: the part before the first dot, with trailing spaces removed, is compared to CON, PRN, AUX, NUL, CONIN$,
  CONOUT$, COM0–9, LPT0–9 and the superscript variants.
- Regression test: ValidatorFileNameTests.WindowsDeviceName_IsInvalid; ValidatorFileNameTests.PlainClientName_IsValid
  (`console.pdf`, `null.pdf`, `com10.pdf` still pass)
- Status: Fixed
- Commit: `3c486fb`

### DT-047 — Server script extension hidden before the real one
- Severity: Medium
- CWE: CWE-434
- Location: src/DocuTrust/Core/Services/DocuTrustFileScanner.cs (`CheckClientFileName`)
- Description: DT-030 compares only the last extension, so `shell.php.pdf` with PDF bytes passed. Apache's
  `mod_mime` applies a handler for every extension in a name, so with `AddHandler application/x-httpd-php .php`
  that file runs as PHP. A PDF can carry PHP code after its header and still be a valid PDF.
- Attack scenario / PoC: upload a PDF containing `<?php ... ?>` named `shell.php.pdf`, then request it.
- Fix: an inner part of the name that is a PHP, ASP.NET, JSP, ColdFusion, CGI/Perl/Python or SSI extension fails
  validation. Other inner parts (`invoice.exe.pdf`, `v1.2.final.pdf`) still pass.
- Regression test: ValidatorFileNameTests.HiddenServerScriptExtension_IsInvalid
- Status: Fixed
- Commit: `f56d32a`

### DT-048 — Indirect PDF values are not resolved before they are judged
- Severity: High
- CWE: CWE-184, CWE-693
- Location: PdfThreatRules.cs, DocuTrustPdfScanner.cs
- Description: Any PDF value may be a reference to another object. The rules read `/S`, `/Subtype`, `/URI` and similar keys only when the value was written in place, so `/S 7 0 R` with `/JavaScript` in object 7 was not recognised by the structural walk.
- Attack scenario / PoC: an `/OpenAction` whose `/S` and `/JS` values sit in compressed objects.
- Fix: New `PdfObjectResolver` resolves every value that decides a verdict. Loops and overly long reference chains are refused.
- Regression test: PdfIndirectValueTests
- Status: Fixed
- Commit: `e457fd5`

### DT-049 — Link checks compare spelling, not what the link opens
- Severity: Medium
- CWE: CWE-184, CWE-20
- Location: OfficePackageInspector.cs, PdfThreatRules.cs
- Description: PDF actions and OOXML relationships each had their own string checks. Leading white space, control characters, `/\host` and percent-encoding hid `file:` and UNC targets from them.
- Attack scenario / PoC: a relationship target of `%5C%5Chost%5Cshare`; opening the document sends the Windows login to that host.
- Fix: `LinkRules` is the only rule for all formats. It ignores white space, control and invisible characters, treats both slashes alike and undoes percent-encoding. Allowed schemes: `http`, `https`, `mailto`, `tel`.
- Regression test: LinkRulesTests, OfficeRelationshipTests
- Status: Fixed
- Commit: `673d9fe`

### DT-050 — The word `stream` in a comment or string blinds the raw PDF scan
- Severity: Medium
- CWE: CWE-436
- Location: PdfRawScanner.cs
- Description: The raw scan skipped everything after the word `stream`, also when it stood in a comment or a string. Objects after it, and a ZIP archive appended to the file, were not seen.
- Attack scenario / PoC: `% stream` before an unreferenced JavaScript object or before an appended archive.
- Fix: A stream body starts only where a parser would start one, and ends at `endstream` or at the next object header. The result does not depend on how the input is split into windows.
- Regression test: PdfStreamBoundaryTests, PdfRawScannerChunkTests
- Status: Fixed
- Commit: `cdff402`

### DT-051 — PDF constructs that load other files are not checked
- Severity: Medium
- CWE: CWE-200, CWE-829
- Location: PdfThreatRules.cs, PdfStructureWalker.cs, PdfRawScanner.cs
- Description: A document base URI, `/Thread` actions that name another file, file specifications on a network share and stream data in an external file (`/F`) were accepted.
- Attack scenario / PoC: `/URI << /Base (file://host/) >>` turns every relative link of the document into a file on that host.
- Fix: All four are judged by `LinkRules` or refused.
- Regression test: PdfRemoteResourceTests, PdfStreamBoundaryTests
- Status: Fixed
- Commit: `e457fd5`, `cdff402`

### DT-052 — Compressed PDF objects outside the walk are not scanned
- Severity: Medium
- CWE: CWE-693
- Location: PdfObjectStreamScanner.cs (new)
- Description: Objects in object streams were seen only by the walk from the catalog. The walk leaves out some subtrees and cannot reach objects that nothing refers to.
- Attack scenario / PoC: a script in a compressed object that only the structure tree refers to.
- Fix: Every object stream gets the same name scan as the raw bytes, within the decompression budget of DT-043.
- Regression test: PdfObjectStreamNameTests
- Status: Fixed
- Commit: `9a5aef8`

### DT-053 — Packages that Office and the scanner read differently
- Severity: High
- CWE: CWE-436
- Location: OfficePackageInspector.cs, PackageModel.cs
- Description: Two ZIP entries with one name, parts stored in pieces (`[0].piece`), percent-encoded part names and padded relationship attributes let the checks look at one thing while Office loads another.
- Attack scenario / PoC: two entries named `word/document.xml`, the first clean and the second with a DDE field.
- Fix: Duplicate names (compared as Office does) and parts in pieces are refused. Part names and relationship attributes are normalised before they are compared.
- Regression test: OfficePackageStructureTests
- Status: Fixed
- Commit: `1645853`

### DT-054 — Imported content (`altChunk`) is not inspected
- Severity: High
- CWE: CWE-829
- Location: OfficePackageInspector.cs
- Description: Word turns the target of an `altChunk` relationship into document content when the file is opened. HTML, MHT and RTF targets were accepted without a look inside.
- Attack scenario / PoC: a `.docx` with an RTF part that carries an Equation Editor object.
- Fix: Only a nested Office package is accepted, and it is inspected like the outer one. RTF is refused anywhere in a package.
- Regression test: OfficeActiveContentTests
- Status: Fixed
- Commit: `1645853`

### DT-055 — ActiveX controls, ribbon callbacks and auto-refreshing connections
- Severity: Medium
- CWE: CWE-829
- Location: OfficePackageInspector.cs, OfficeXmlContentScanner.cs
- Description: An earlier recommendation: these were not analysed.
- Attack scenario / PoC: a workbook whose connection has `refreshOnLoad="1"` and a web query to a host of the attacker.
- Fix: ActiveX parts and relationships, custom ribbon parts that name a macro, and connections that refresh without a click are refused. Web queries are judged by `LinkRules`.
- Regression test: OfficeActiveContentTests
- Status: Fixed
- Commit: `1645853`

### DT-056 — Targets of Word field codes are not checked
- Severity: Medium
- CWE: CWE-200, CWE-829
- Location: FieldInstruction.cs (new)
- Description: Only DDE fields were looked at. A network path that is refused in a relationship was accepted in `INCLUDEPICTURE`, `INCLUDETEXT`, `LINK`, `RD` and `HYPERLINK`.
- Attack scenario / PoC: an `INCLUDEPICTURE` field with a UNC path loads the picture, and sends the Windows login, when the document is opened.
- Fix: Each field has a rule for where its target is and what it may open. A target computed by a nested field, and `DATABASE` fields, are refused.
- Regression test: OfficeFieldLinkTests
- Status: Fixed
- Commit: `b66c83b`

### DT-057 — Embedded OLE objects are searched for names instead of read
- Severity: High
- CWE: CWE-693
- Location: OfficePackageInspector.cs, CompoundFileInspector.cs, CompoundFile.cs (new)
- Description: OLE objects inside a package were searched for a few stream names. Linked objects (URL and script monikers), classes that are known to be abused, and documents with macros nested in the object were not found.
- Attack scenario / PoC: an OLE link object with a URL moniker to a script, the technique of CVE-2017-0199.
- Fix: `CompoundFile` reads the structure within fixed bounds; class identifiers, streams and embedded documents are judged. An object that cannot be read is refused.
- Regression test: OleObjectStructureTests, CompoundFileInspectorTests
- Status: Fixed
- Commit: `ff8f9ad`

### DT-058 — Legacy Office files are judged by keywords
- Severity: High
- CWE: CWE-693, CWE-184
- Location: DocuTrustOfficeScanner.cs, LegacyWordRules.cs, LegacyExcelRules.cs, LegacyPowerPointRules.cs (new)
- Description: Excel 4.0 macro sheets, VBA stored without a known name, Word DDE and remote-picture fields, Excel DDE and UNC links, PowerPoint run-program actions and compressed objects in `.ppt` files passed. At the same time any text with the word "Shell" was refused.
- Attack scenario / PoC: a real `.xls` with a macro sheet, saved by Excel, was reported as clean.
- Fix: Rules for each format read the records where the program keeps this content. The keyword search stays as a second step for what the structure does not reach. A file whose structure cannot be read is refused.
- Regression test: LegacyStructureTests, OfficeLegacyScanTests
- Status: Fixed
- Commit: `ff8f9ad`

### DT-059 — Client file names with deceptive characters
- Severity: Low
- CWE: CWE-451, CWE-20
- Location: DocuTrustFileScanner.cs
- Description: Names could contain characters that reverse the text on screen, HTML markup and quotes, line separators, and any number of characters.
- Attack scenario / PoC: a name with U+202E (right-to-left override) before `fdp.exe` is shown as if it ended in `exe.pdf`.
- Fix: These names, and names over 255 characters, are refused. The marks and joiners that Arabic, Persian and Hebrew names need stay allowed.
- Regression test: ValidatorFileNameTests
- Status: Fixed
- Commit: `d616c16`

### DT-060 — The expected extension `.jpeg` refuses every file
- Severity: Low
- CWE: CWE-697
- Location: DocuTrustFileScanner.cs
- Description: The detected type is always reported under one spelling, so an expected `.jpeg`, `.tiff`, `.html` or `.mpeg` never matched. This is a functional bug and fails closed.
- Attack scenario / PoC: none. An application may work around it by dropping the check.
- Fix: Both spellings match, and spaces around the expected extension are ignored.
- Regression test: ValidatorTests
- Status: Fixed
- Commit: `d616c16`

### DT-061 — PowerPoint encryption marker swapped
- Severity: High
- CWE: CWE-697, CWE-636
- Location: CompoundFileInspector.cs
- Description: The fix of DT-015 used the two values of `CurrentUserAtom.headerToken` the wrong way round. Every ordinary `.ppt` file was refused as password-protected, and a protected one was not recognised. The test had the same mistake, so it agreed with the code.
- Attack scenario / PoC: an encrypted `.ppt`, whose content nobody can scan, was treated like a readable one.
- Fix: `0xF3D1C4DF` marks an encrypted presentation, `0xE391C05F` one that is not. Found by scanning files that PowerPoint itself wrote.
- Regression test: OfficeEncryptionTests
- Status: Fixed
- Commit: `360023b`

### DT-062 — A small PDF overflows the stack of the parser and ends the process
- Severity: High
- CWE: CWE-674, CWE-789
- Location: DocuTrustPdfScanner.cs (every call into PdfPig 0.1.16)
- Description: While it opens a file, PdfPig expands the page tree and the tree of named destinations by recursion, reads the length of a stream from another object by recursion, and follows an object that is only a reference without a limit. For a cross-reference stream it reserves one row on the stack from the field widths in the file, also when their sum is negative. None of this is needed to find threats. The upgrade of DT-028 fixed other cases.
- Attack scenario / PoC: a file of about 400 bytes whose name tree lists itself (`/Kids [4 0 R]` in object 4), or with `/W [1 -9 2]`. In .NET a stack overflow cannot be caught, so one upload ends the web server process.
- Fix: `PdfPreflight` reads the raw bytes first and finds every `/Kids`, every object that is only a reference, and every object stream without a filter. PdfPig sees the file through `PdfParserStream`, which replaces one letter of `/Kids` (same length, so no offset moves) and shows those objects as a name. `PdfTreeCheck` walks both trees without recursion, and `PdfObjectResolver` follows the references, at most eight. `PdfDecodeLimiter` hides `/Kids` in compressed objects and refuses impossible field widths. `PdfParserStream` stops any other recursion that reads the file before the stack is full. Forms that could be read in two ways are refused.
- Regression test: PdfParserHazardTests, PdfPreflightTests, PdfParserStreamTests, PdfDecodeLimiterTests
- Status: Fixed. PdfPig's development branch no longer has these problems, but no stable release contains the fixes yet. Update when 0.1.17 is released; the guard can stay as a second line of defence.
- Commit: `3c05512`

### DT-063 — A small PDF keeps the parser busy for minutes or fills the memory
- Severity: High
- CWE: CWE-400, CWE-770
- Location: DocuTrustPdfScanner.cs, ScanLimits.cs
- Description: A name tree in which every level lists the next one twice doubles the work with each of its levels, and a loop of 5,000 pages took 11 seconds and 1 GB. PdfPig also makes lists as long as the numbers in `/Index`, `/Size` and `/N` say. The time limit of DT-039 was only checked between the calls into PdfPig, so it could not stop any of them.
- Attack scenario / PoC: 2 KB with 40 levels need 2^40 steps; `/Index [0 2000000000]` in 471 bytes.
- Fix: The trees are hidden and checked as in DT-062, where a branch that is reached twice is refused. Declared counts are limited before PdfPig reads them (5,000,000 cross-reference entries for the whole document, 200,000 objects in one object stream). `PdfParserStream` checks the time limit whenever PdfPig reads.
- Regression test: PdfParserHazardTests.TimeLimit_InterruptsTheParser (the old code was still busy after more than a minute with a limit of 0.3 seconds) and the tests of DT-062
- Status: Fixed
- Commit: `3c05512`

### DT-064 — Damaged PDF files cause an exception instead of a verdict
- Severity: Low
- CWE: CWE-755
- Location: DocuTrustPdfScanner.cs (`InspectStructure`)
- Description: PdfPig reads most objects only when somebody asks for them. An error in such an object came out of `ScanAsync` as `DocuTrustValidationException`, which stands for a failure of the scan and not of the file.
- Attack scenario / PoC: 300,000 nested arrays in a compressed object. An application that treats the exception as a server error reports a fault that any user can cause.
- Fix: Every error that the content causes is now the verdict "The PDF file is damaged". Cancellation and errors of the upload itself are still thrown. A stream that cannot seek is refused with `IsScanned = false`.
- Regression test: PdfParserHazardTests
- Status: Fixed
- Commit: `3c05512`, `63eb0ea`

### DT-065 — Word field codes that Word reads differently hide DDE
- Severity: High
- CWE: CWE-436, CWE-693
- Location: OfficeXmlContentScanner.cs, FieldInstruction.cs; new: WordFieldReader.cs, WordHiddenStyles.cs, OfficeXml.cs
- Description: The scanner joined the text of the `w:instrText` elements and judged the result. Word does more: it also uses ordinary text (`w:t`) in the code, separates words at tabs, line breaks and paragraph marks, and skips deleted, moved and hidden text, unknown elements and the alternatives it does not need. Wherever the two differed, a DDE or remote-file field could be hidden. This also worked in 1.2.0.
- Attack scenario / PoC: a field whose code `DDEAUTO …` is written in `w:t`, or stands behind a deleted `QUOTE z`, was reported as clean. 19 such forms are in the regression tests. Word's reading of each was measured with harmless `PAGE` and `QUOTE` fields.
- Fix: `WordFieldReader` rebuilds the code that Word runs. A code with deletions is judged with and without them. A code that is partly hidden, or contains alternatives or unknown elements, has no single meaning and is refused. An attribute counts only in the namespace that Word reads.
- The same review tightened DT-058: `.doc` fields with padding, nested fields or a target further away than is read, network paths that an `.xls` file stores without encoding, and compound file headers with values that readers interpret differently.
- Regression test: OfficeFieldEvasionTests, LegacyStructureTests
- Status: Fixed
- Commit: `e7c8d2a`, `4c30ec1`

### DT-066 — PDF objects with several values hide a link target
- Severity: Medium
- CWE: CWE-436
- Location: PdfRawScanner.cs, PdfObjectResolver.cs
- Description: An object must hold one value. When it holds several, PdfPig uses the last one and other readers use the first, so the checks ran on a value that the reader never uses. This also worked in 1.2.0. Dangerous names such as `/Launch` were still found by the raw scan.
- Attack scenario / PoC: `4 0 obj << /S /URI /URI (file:///…) >> << /S /URI /URI (https://…) >> endobj` was reported as clean.
- Fix: The raw scan counts the values of every object. More than one, or a dictionary or array that is still open at the end, is refused. An object that holds a word instead of a value is refused as damaged.
- Regression test: PdfAmbiguousObjectTests
- Status: Fixed
- Commit: `88f91c4`

---

## Breaking changes / Recommendations

1.3.0 adds `IDocuTrustContentScanner`, `DocuTrustContentScanner`, `DocuTrustScanOptions` and an overload of
`AddDocuTrust`. No existing public type, member or signature changed (`IDocuTrustFileValidator`, `DocuTrustValidationResult`,
`DocuTrustFileCheckResult`, `DocuTrustValidationException`, `DocuTrustExtensions` are source- and binary-compatible;
only XML doc comments changed). The following
**behaviour** changes are deliberate (fail closed) and should be called out in release notes:

| # | Change | Finding |
| --- | --- | --- |
| B1 | `ValidateFileAsync` with an empty/whitespace/`.` `expectedExtension` returns `IsValid = false` (detected type still reported). | DT-029 |
| B2 | `ValidateFileAsync` rejects uploads whose client file name has a different extension, contains control characters, NUL or `:`. Names without an extension are still accepted. | DT-030 |
| B3 | ZIP (OOXML) and OLE containers larger than 100 MB are rejected by all validator methods before format inspection. | DT-031 |
| B4 | Path methods return `IsValid = false` for empty files, FIFOs, devices and other non-regular files instead of trying to read them. | DT-034 |
| B5 | Exception and result messages changed to constant text (no file names, paths, entry names or exception text). Code that parsed messages must be updated. | DT-016, DT-033 |
| B6 | Scanners (internal API): `GetPageAsync` returns the scan verdict with `Page = null` when a file is not clean; non-Office input to the Office scanner is rejected; encrypted and timed-out scans report `IsScanned = false`; `IsEncrypted` is reported for decryptable encrypted PDFs. | DT-017, DT-019, DT-025, DT-039 |
| B7 | More files are flagged: macro-enabled content types, every external relationship with a non-web scheme or UNC target, remote frames/sub-documents, `/AA` anywhere in a PDF, multimedia/RichMedia/3D/Screen annotations, SubmitForm, appended ZIPs, encrypted Office files, deep or cyclic action chains, and any limit or parse failure. | DT-009..DT-027 |
| B8 | Test project: `xunit` 2.9.3 / `xunit.runner.visualstudio` 2.8.2. Library: `FileSignatures` 7.3.0, `PdfPig` 0.1.16. | DT-028, DT-035, DT-036 |
| B9 | `ValidateFileAsync` rejects client names with `/` or `\`, including full client paths such as `C:\Users\me\report.pdf`, and names made only of dots and spaces. | DT-045 |
| B10 | `ValidateFileAsync` rejects Windows device names (`CON.pdf`) and names with a server script extension before the real one (`shell.php.pdf`). | DT-046, DT-047 |
| B11 | All validator methods reject ZIPs with more than 65,535 entries, and ZIPs whose directory can't be read (these used to come back as `zip`). | DT-044 |
| B12 | PDF scans fail closed on streams that decode beyond 64 MB, documents that decode beyond 256 MB in total, streams over 1 MB compressed beyond 100:1, and streams that would need the CCITTFax or JBIG2 bitmap codecs. | DT-043 |
| B13 | Client names over 255 characters, and names with `<`, `>`, `"`, line separators or text-direction overrides, are rejected. | DT-059 |
| B14 | `.jpeg`, `.tiff`, `.html` and `.mpeg` are accepted as the expected extension. | DT-060 |
| B15 | More PDF files are flagged: indirect values, base URIs and file references that point to files or network shares, external stream data, names in any compressed object. | DT-048, DT-050..DT-052 |
| B16 | More Office packages are flagged: duplicate or split parts, imported HTML/MHT/RTF, ActiveX, ribbon callbacks, connections that refresh by themselves, `DATABASE` fields, field targets on a network path. | DT-053..DT-056 |
| B17 | A legacy Office file is refused when its structure cannot be read, when it is not a Word, Excel or PowerPoint document, or when the stream is not seekable (`IsScanned = false`). | DT-057, DT-058 |
| B18 | Fewer files are flagged: ordinary `.ppt` files, text with the words `Shell` or `Execute` in `.doc`/`.xls`, and `tel:` links. | DT-049, DT-058, DT-061 |
| B19 | Building the repository needs the .NET 10 SDK. | – |
| B20 | Unusual PDF files are refused: page or name trees that contain a loop or more than 1,000 levels, object streams described in an unusual way, and uncompressed object streams in an encrypted file (PyMuPDF can write these). | DT-062, DT-063 |
| B21 | Files that programs read differently are refused: Word field codes with alternatives, unknown elements or partly hidden text, PDF objects with more than one value, and compound files with unusual header values. | DT-065, DT-066 |

Recommendations (not implemented; additive or outside the library's scope). The earlier ones about a public scanner,
options, legacy parsing, ActiveX, data connections and pinned actions are done in 1.3.0:

1. **Isolate parsing.** Run content scans in a separate worker process or container with memory/CPU limits: a stack
   overflow or native crash inside a third-party parser cannot be caught in-process (see Residual risks).
2. **Encrypted PDFs by policy.** Owner-password-only PDFs are decrypted and scanned (`IsEncrypted = true`,
   `IsClean` from the scan). Deployments that want to reject all encryption should treat `IsEncrypted` as a reject.
3. **Serving uploads.** Store files under server-generated names, serve them from a separate origin with
   `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`: magic-byte validation cannot rule out
   content-sniffing polyglots of other formats (e.g. PDF + HTML).
4. **Exact VBA analysis.** Every VBA project is refused, whatever its code does. Reading the compressed source (MS-OVBA)
   would allow a policy for harmless macros.
5. **Clean-up.** `FileSize.MaxEmbeddedStreamSize` is unused since DT-021 and can be removed.

## Residual risks

- **Uncatchable failures in third-party parsers.** PdfPig, the OpenXML SDK, System.IO.Packaging and OpenMcdf (via
  FileSignatures) parse hostile input in-process. A `StackOverflowException` or native crash terminates the host and
  cannot be caught. DT-028, DT-035 and DT-062 remove the known cases; only process isolation (Recommendation 1) removes
  the class.
- **Timeouts are cooperative.** The 2-minute budget is checked between steps and whenever PdfPig reads the file
  (DT-063). A long calculation inside PdfPig that reads nothing, or a call into the OpenXML SDK, cannot be interrupted.
- **PDF parser differentials.** The structural walk sees the document as PdfPig parses it (lenient mode). Another reader
  can repair a damaged file in another way. The raw scan and the scan of all compressed objects (DT-050, DT-052) reduce
  this, because they do not depend on how objects are linked. Behaviour in Adobe Acrobat was not tested.
- **PDF false positives (fail closed).** The raw scan flags dangerous names anywhere outside stream bodies, so a benign
  PDF that uses e.g. `/JS` or `/AA` as a resource name, or in a comment or string, is rejected. So is a PDF whose
  uncompressed page text contains `/First` followed by a number (DT-062).
- **Dangling references** are recognised through PdfPig's exception message text. If a future PdfPig changes that
  message, such PDFs fail closed (no fail-open).
- **Decryptable encrypted PDFs:** strings and streams are encrypted, so the raw scan only sees dictionary keys; the
  structural walk sees decrypted objects through PdfPig.
- **Legacy Office:** not covered are field instructions that a fast-saved `.doc` stores in several pieces (the piece table is
  not followed), hyperlink targets in the property streams, and WordBasic macros of Word 95 and older. Deleted or hidden text
  inside a `.doc` field code is judged like any other text, because the formatting data is not read, so it can still
  disguise the name of a field.
- **Attached templates:** any external template is refused, also one on a local drive. Documents made from some of
  Word's own templates (Origin and Adjacency letters) have such a link.
- **Office add-ins:** task-pane web extensions are not judged.
- **PDF decoding cost:** the decompression limits bound memory, not CPU. Each Flate stream is inflated once to
  measure it and again by PdfPig, so within the 256 MB budget a scan can spend up to about twice the inflation
  time. Image filters other than CCITTFax/JBIG2 (DCT, JPX) are passed through unchanged; DocuTrust never asks
  PdfPig for decoded image data.
- **ZIP:** .NET 8's `ZipArchive` truncates inflation at the declared size (verified on runtime 8.0.31). DocuTrust
  does not rely on this: `BoundedReadStream` counts real bytes.
- **Paths:** a local attacker who can swap a file between the `stat` and `open` calls (TOCTOU) can still present a
  FIFO; symlinks are followed by design; traversal and UNC paths remain the caller's responsibility (documented).
- **Type validation is not content validation:** `IDocuTrustFileValidator` identifies formats; use
  `IDocuTrustContentScanner` for macros and scripts. Neither detects polyglots of other formats, such as PDF + HTML.
