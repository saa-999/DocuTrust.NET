using System.Buffers;
using System.Text;
using Microsoft.AspNetCore.Http;
using UglyToad.PdfPig;
using UglyToad.PdfPig.Content;
using UglyToad.PdfPig.DocumentLayoutAnalysis.WordExtractor;
using UglyToad.PdfPig.Exceptions;
using UglyToad.PdfPig.Tokens;
using DocuTrust.Core.Abstractions;
using DocuTrust.Core.Models;
using DocuTrust.Core.Constants;
using DocuTrust.Core.Scanning;
using DocuTrust.Exceptions;

namespace DocuTrust.Core.Services;

internal class DocuTrustPdfScanner : IDocuTrustContentFile
{
    private readonly ArrayPool<byte> _bufferPool;
    private readonly PdfScanLimits _limits;

    public DocuTrustPdfScanner() : this(ArrayPool<byte>.Shared, PdfScanLimits.Default)
    {
    }

    internal DocuTrustPdfScanner(ArrayPool<byte> bufferPool) : this(bufferPool, PdfScanLimits.Default)
    {
    }

    internal DocuTrustPdfScanner(ArrayPool<byte> bufferPool, PdfScanLimits limits)
    {
        _bufferPool = bufferPool;
        _limits = limits;
    }

    /// <summary>
    /// Extracts text. The full security scan runs first on the same parsed document: a PDF that is not clean is
    /// returned as the scan verdict (no text), so <c>IsClean = true</c> here always means "scanned and clean".
    /// </summary>
    public async Task<DocuTrustFileCheckResult> GetPageAsync(int pageNumber, int allPages, IFormFile file, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            return await ScanTimeLimit.RunAsync(_limits.ScanTimeout, token,
                budget => ScanCoreAsync(file, pdf => ExtractText(pdf, pageNumber, allPages, budget), budget));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new DocuTrustValidationException("Failed to extract text from PDF.", ex);
        }
    }

    public async Task<DocuTrustFileCheckResult> ScanFileContentAsync(IFormFile file, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            return await ScanTimeLimit.RunAsync(_limits.ScanTimeout, token,
                budget => ScanCoreAsync(file, extract: null, budget));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new DocuTrustValidationException("Deep scan of PDF failed.", ex);
        }
    }

    /// <summary>
    /// One raw pass over the bytes (size, header, dangerous names, traps for the parser), then one PdfPig parse with
    /// the trees hidden for the structural checks. Text extraction needs the page tree, so it opens the file again,
    /// after the checks have shown that the tree is safe to expand.
    /// </summary>
    private async Task<DocuTrustFileCheckResult> ScanCoreAsync(IFormFile file, Func<PdfDocument, DocuTrustFileCheckResult>? extract, CancellationToken token)
    {
        // Raw bytes first: obviously hostile files never reach the parser, and objects the parser never
        // surfaces (unreferenced, older incremental revisions) are still seen.
        var preflight = new PdfPreflight(_limits.MaxObjects);
        var rawThreat = await RawScanAsync(file, preflight, token);
        if (rawThreat != null)
            return rawThreat;

        using var stream = file.OpenReadStream();
        if (!stream.CanSeek)
            return new DocuTrustFileCheckResult { IsClean = false, Message = "PDF scanning requires a seekable stream.", IsScanned = false };
        BytePatch[] hideTrees = [.. preflight.KidsPatches, .. preflight.ReferencePatches];
        Array.Sort(hideTrees, (a, b) => a.Position.CompareTo(b.Position));
        PdfParserStream guarded = new(stream, hideTrees, token, preflight.PlainObjectStreams);
        var result = Parse(guarded, new PdfDecodeLimiter(_limits, hideTrees: true), Inspect, token);

        return result.IsClean && extract != null
            ? Parse(new PdfParserStream(stream, [.. preflight.ReferencePatches], token), new PdfDecodeLimiter(_limits), (pdf, _) => extract(pdf), token)
            : result;

        DocuTrustFileCheckResult Inspect(PdfDocument pdf, PdfDecodeLimiter limiter) =>
            InspectStructure(pdf, limiter, token) is { } threat
                ? new DocuTrustFileCheckResult { IsClean = false, IsEncrypted = pdf.IsEncrypted, Message = threat, IsScanned = true }
                : new DocuTrustFileCheckResult { IsClean = true, IsEncrypted = pdf.IsEncrypted, Message = "The PDF file passed behavioral analysis.", IsScanned = true };
    }

    /// <summary>
    /// Opens the file with PdfPig, runs <paramref name="use"/> on it and disposes <paramref name="stream"/>. Whatever the
    /// file makes the parser do becomes a verdict; only cancellation and a failure to read the upload itself are thrown.
    /// </summary>
    private static DocuTrustFileCheckResult Parse(
        PdfParserStream stream,
        PdfDecodeLimiter limiter,
        Func<PdfDocument, PdfDecodeLimiter, DocuTrustFileCheckResult> use,
        CancellationToken token)
    {
        // Every stream PdfPig decodes goes through the limiter, which refuses decompression bombs before the
        // decoded bytes are allocated, and every byte it reads comes from the guarded stream. The lenient parser may
        // swallow their exceptions and carry on without the data (which would hide its objects), so both are asked
        // again at the end.
        using var _ = stream;
        DocuTrustFileCheckResult result;
        try
        {
            using var pdf = PdfDocument.Open(stream, new ParsingOptions { FilterProvider = limiter });
            result = use(pdf, limiter);
        }
        catch (PdfDocumentEncryptedException)
        {
            // The content could not be decrypted, so nothing was scanned: never report it clean.
            result = new DocuTrustFileCheckResult { IsEncrypted = true, Message = "The PDF file is encrypted and cannot be scanned.", IsScanned = false, IsClean = false };
        }
        catch (ScanLimitExceededException ex)
        {
            result = LimitExceeded(ex.Message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result = new DocuTrustFileCheckResult { IsClean = false, Message = "The PDF file is damaged: it cannot be parsed.", IsScanned = true };
        }

        token.ThrowIfCancellationRequested();
        stream.ReadFailure?.Throw();
        return (limiter.Violation ?? stream.Violation) is { } violation ? LimitExceeded(violation) : result;
    }

    private string? InspectStructure(PdfDocument pdf, PdfDecodeLimiter limiter, CancellationToken token)
    {
        var catalog = pdf.Structure.Catalog.CatalogDictionary;
        var resolver = new PdfObjectResolver(pdf);

        if (ScanCatalogActions(catalog, resolver, out string actionMessage, token))
            return actionMessage;

        if (catalog.TryGet(NameToken.Names, out IToken? namesToken) && IsNamesDictionaryMalicious(namesToken, resolver, out string namesMessage))
            return namesMessage;

        if (catalog.TryGet(NameToken.Create("AA"), out IToken? _))
            return "Suspicious Additional Actions (/AA) detected in catalog.";

        if (catalog.TryGet(NameToken.Create("AcroForm"), out IToken? acroFormToken) && IsAcroFormSuspicious(acroFormToken, resolver, out string formMessage, token))
            return $"Suspicious content in AcroForm: {formMessage}";

        // Every object reachable from the catalog (pages, annotations, outlines, name trees, fields, objects in
        // compressed object streams) — without parsing page content streams.
        return PdfTreeCheck.FindProblem(catalog, resolver, _limits.MaxObjects, token)
            ?? PdfStructureWalker.FindThreat(catalog, resolver, token, _limits.MaxObjects)
            // Then the names of every compressed object, including those the walk leaves out or cannot reach.
            ?? PdfObjectStreamScanner.FindThreat(pdf, limiter, token);
    }

    /// <summary>Extracts words with limits on page count, glyphs per page and total characters (all fail closed).</summary>
    private DocuTrustFileCheckResult ExtractText(PdfDocument pdf, int pageNumber, int allPages, CancellationToken token)
    {
        if (allPages != 0 || pageNumber == 0)
        {
            if (pdf.NumberOfPages > _limits.MaxPages)
                return LimitExceeded("PDF exceeds the page-count limit for text extraction.");

            var allText = new StringBuilder();
            foreach (var page in pdf.GetPages())
            {
                token.ThrowIfCancellationRequested();
                if (page.Letters.Count > _limits.MaxLettersPerPage)
                    return LimitExceeded("PDF page exceeds the glyph limit for text extraction.");

                var words = page.GetWords(NearestNeighbourWordExtractor.Instance);
                allText.AppendLine(string.Join(" ", words.Select(w => w.Text)));
                if (allText.Length > _limits.MaxExtractedTextChars)
                    return LimitExceeded("Extracted text exceeds the safety size limit.");
            }
            return new DocuTrustFileCheckResult { IsClean = true, IsEncrypted = pdf.IsEncrypted, Page = allText.ToString(), Message = "Extracted all pages.", IsScanned = true };
        }

        token.ThrowIfCancellationRequested();
        if (pageNumber > pdf.NumberOfPages || pageNumber < 1)
            return new DocuTrustFileCheckResult { IsClean = false, Message = "Requested page index out of range.", IsScanned = true };

        var single = pdf.GetPage(pageNumber);
        if (single.Letters.Count > _limits.MaxLettersPerPage)
            return LimitExceeded("PDF page exceeds the glyph limit for text extraction.");

        var text = string.Join(" ", single.GetWords(NearestNeighbourWordExtractor.Instance).Select(w => w.Text));
        if (text.Length > _limits.MaxExtractedTextChars)
            return LimitExceeded("Extracted text exceeds the safety size limit.");

        return new DocuTrustFileCheckResult { IsClean = true, IsEncrypted = pdf.IsEncrypted, Page = text, Message = $"Extracted page {pageNumber}.", IsScanned = true };
    }

    private static DocuTrustFileCheckResult LimitExceeded(string message) => new() { IsClean = false, Message = message, IsScanned = true };

    private async Task<DocuTrustFileCheckResult?> RawScanAsync(IFormFile file, PdfPreflight preflight, CancellationToken token)
    {
        if (file.Length > FileSize.MaxPdfSizeBytes)
            return new DocuTrustFileCheckResult { IsClean = false, Message = "File exceeds maximum safety size limit.", IsScanned = true };

        var scanner = new PdfRawScanner();
        bool validHeader = false;
        bool holdsZip = false;
        ChunkReadResult read;
        using (var stream = file.OpenReadStream())
        {
            // The first window always holds at least min(file length, 64 KB) bytes, so the header check is exact.
            read = await PooledChunkReader.ReadAsync(
                stream, _bufferPool, overlap: 0, FileSize.MaxPdfSizeBytes,
                (window, offset) =>
                {
                    if (offset == 0 && !window.StartsWith("%PDF-"u8))
                        return true;
                    validHeader = true;
                    scanner.Feed(window);
                    preflight.Feed(window, offset);
                    return false;
                },
                token).ConfigureAwait(false);

            // The raw scan ignores stream bodies, where a complete archive would still open as a ZIP file.
            if (validHeader && !read.LimitExceeded && stream.CanSeek)
            {
                holdsZip = ZipPreflight.HasDirectory(stream, _bufferPool);
                if (scanner.Threat == null && !holdsZip)
                    preflight.Complete(stream, token);
            }
        }
        scanner.Complete();

        if (read.LimitExceeded)
            return new DocuTrustFileCheckResult { IsClean = false, Message = "File exceeds maximum safety size limit.", IsScanned = true };

        if (!validHeader)
            return new DocuTrustFileCheckResult { IsClean = false, Message = "Invalid PDF header signature.", IsScanned = true };

        var threat = scanner.Threat ?? (holdsZip ? PdfRawScanner.PolyglotMessage : preflight.Problem);
        return threat == null
            ? null
            : new DocuTrustFileCheckResult { IsClean = false, IsEncrypted = scanner.SawEncrypt, Message = threat, IsScanned = true };
    }

    private static bool ScanCatalogActions(DictionaryToken catalog, PdfObjectResolver resolver, out string message, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        message = string.Empty;
        if (catalog.TryGet(NameToken.OpenAction, out IToken? openAction))
        {
            if (IsActionMalicious(openAction, resolver, out message, token))
            {
                message = $"Malicious OpenAction: {message}";
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Walks an action and its <c>/Next</c> chain (a single action or an array of actions, ISO 32000-1 §12.6.2)
    /// iteratively. Exceeding the depth limit or revisiting an object (a cycle) is treated as malicious.
    /// </summary>
    private static bool IsActionMalicious(IToken root, PdfObjectResolver resolver, out string message, CancellationToken cancellationToken)
    {
        message = string.Empty;
        var pending = new Stack<(IToken Token, int Depth)>();
        var visited = new HashSet<UglyToad.PdfPig.Core.IndirectReference>();
        pending.Push((root, 0));

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (current, depth) = pending.Pop();

            if (depth > FileSize.MaxNestingDepth)
            {
                message = "Action chain exceeds the maximum nesting depth.";
                return true;
            }

            if (current is IndirectReferenceToken reference && !visited.Add(reference.Data))
            {
                message = "Cyclic action chain detected.";
                return true;
            }

            var actionDict = resolver.ResolveDictionary(current);
            if (actionDict == null)
                continue;

            // Covers every dangerous /S type, /URI schemes and a /JS key without /S.
            if (PdfThreatRules.Inspect(actionDict, resolver) is { } threat)
            {
                message = threat;
                return true;
            }

            if (actionDict.TryGet(NameToken.Create("Next"), out IToken? next))
            {
                // The array itself may be stored in its own object.
                if (resolver.Resolve(next) is ArrayToken nextActions)
                {
                    foreach (var item in nextActions.Data)
                        pending.Push((item, depth + 1));
                }
                else
                {
                    pending.Push((next, depth + 1));
                }
            }
        }

        return false;
    }

    private static bool IsNamesDictionaryMalicious(IToken token, PdfObjectResolver resolver, out string message)
    {
        message = string.Empty;
        var namesDict = resolver.ResolveDictionary(token);
        if (namesDict == null) return false;

        if (namesDict.TryGet(NameToken.EmbeddedFiles, out _))
        {
            message = "Embedded files (payload carrier) detected in Names dictionary.";
            return true;
        }

        if (namesDict.TryGet(NameToken.JavaScript, out _) || namesDict.TryGet(NameToken.Create("JS"), out _))
        {
            message = "JavaScript tree detected in Names dictionary.";
            return true;
        }

        return false;
    }

    private static bool IsAcroFormSuspicious(IToken token, PdfObjectResolver resolver, out string message, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        message = string.Empty;
        var acroForm = resolver.ResolveDictionary(token);
        if (acroForm == null)
            return false;

        if (PdfThreatRules.Inspect(acroForm, resolver) is { } formThreat)
        {
            message = formThreat;
            return true;
        }

        if (!acroForm.TryGet(NameToken.Create("Fields"), out IToken? fieldsToken))
            return false;

        // Fields (and their /Kids) carry keystroke/format/validate/calculate scripts in /AA even without a widget.
        var pending = new Stack<(IToken Token, int Depth)>();
        var visited = new HashSet<UglyToad.PdfPig.Core.IndirectReference>();
        if (resolver.Resolve(fieldsToken) is ArrayToken roots)
            foreach (var field in roots.Data)
                pending.Push((field, 0));

        int inspected = 0;
        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (current, depth) = pending.Pop();
            if (depth > FileSize.MaxNestingDepth || ++inspected > MaxFormFields)
            {
                message = "Form field tree exceeds the inspection limits.";
                return true;
            }
            if (current is IndirectReferenceToken reference && !visited.Add(reference.Data))
                continue;

            var field = resolver.ResolveDictionary(current);
            if (field == null)
                continue;

            if (PdfThreatRules.Inspect(field, resolver) is { } fieldThreat)
            {
                message = fieldThreat;
                return true;
            }
            if (field.TryGet(NameToken.A, out IToken? action) && IsActionMalicious(action, resolver, out message, cancellationToken))
                return true;

            if (field.TryGet(PdfPreflight.HiddenKids, out IToken? kidsToken) && resolver.Resolve(kidsToken) is ArrayToken kids)
                foreach (var kid in kids.Data)
                    pending.Push((kid, depth + 1));
        }
        return false;
    }

    private const int MaxFormFields = 100_000;
}
