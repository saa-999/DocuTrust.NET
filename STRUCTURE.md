# Project structure

```text
src/DocuTrust/
├── Core/
│   ├── Abstractions/     The public interfaces: IDocuTrustFileValidator, IDocuTrustContentScanner
│   ├── Models/           Results and options
│   ├── Services/         DocuTrustFileScanner checks types. DocuTrustContentScanner picks the PDF or the Office scanner.
│   ├── Scanning/         The rules and the readers that the scanners use (internal)
│   └── Constants/        The built-in limits
├── Extensions/           AddDocuTrust()
└── Exceptions/           DocuTrustValidationException
tests/DocuTrust.UnitTests/
├── TestSupport/          Builders that write PDF, Office and OLE files for the tests
└── *Tests.cs             One file for each behaviour
samples/BasicUsage/       A console app that shows the public API
docs/                     Guides and API reference
```

## Where to look in `Core/Scanning`

| Topic | Files |
| --- | --- |
| Links, in every format | `LinkRules` |
| Keyword search | `KeywordSet`, `PooledChunkReader` |
| PDF | `PdfRawScanner` (bytes), `PdfStructureWalker` and `PdfObjectStreamScanner` (objects), `PdfThreatRules`, `PdfObjectResolver` |
| Protection of the PDF parser | `PdfPreflight` with `PdfNameMatcher` and `PdfSyntax` (before parsing), `PdfParserStream` and `PdfDecodeLimiter` (while parsing), `PdfTreeCheck` (after parsing) |
| `.docx`, `.xlsx`, `.pptx` | `ZipPreflight`, `OfficePackageInspector`, `PackageModel`, `OfficeXmlContentScanner`, `WordFieldReader` with `WordHiddenStyles` and `FieldInstruction` (Word fields), `OfficeXml`, `SafeXml` |
| `.doc`, `.xls`, `.ppt` and OLE objects | `CompoundFile` (reader), `CompoundFileInspector`, `LegacyWordRules`, `LegacyExcelRules`, `LegacyPowerPointRules` |
| Limits | `ScanLimits`, `BoundedReadStream` |
