using System.Buffers;
using System.IO.Compression;
using System.Xml;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// First pass over an OOXML package: reads every part through a <see cref="BoundedReadStream"/> so the real
/// decompressed size, the shared budget and the compression ratio are enforced before any parser sees the package,
/// determines the document kind from the package's own content types, and inspects every part's content. Embedded
/// files of either container format, OOXML or OLE, are inspected the same way, down to a fixed depth.
/// </summary>
internal sealed class OfficePackageInspector
{
    private const string ContentTypesEntry = "[Content_Types].xml";
    private const string RootRelationshipsEntry = "_rels/.rels";
    private const string VbaMessage = "VBA Macros detected in package.";
    private const string XlmMessage = "Excel 4.0 (XLM) macro sheet detected in package.";
    private const string ExecutableMessage = "Suspicious embedded executable found in package.";
    private const string UnreadableOleMessage = "Embedded OLE object that cannot be read detected in package.";
    private const string EncryptedOleMessage = "Embedded encrypted document (cannot be scanned) detected in package.";
    private const string OlePackageMessage = "Embedded OLE Package object (file carrier) detected in package.";
    private const string EquationMessage = "Embedded Equation Editor object detected in package.";
    private const string ActiveXMessage = "ActiveX control detected in package.";
    private const string RtfMessage = "RTF content embedded in an Office package detected.";
    private const string ImportedContentMessage = "Imported content (altChunk) that is not a scannable Office file detected.";

    // Office finds macro code through content types and relationships, not file names (MS-OFFMACRO2, MS-OI29500).
    private static readonly string[] VbaContentTypeMarkers = ["macroEnabled", "vbaProject", "vbaData"];
    private static readonly string[] XlmContentTypeMarkers = ["macrosheet"];
    private static readonly string[] VbaRelationshipSuffixes = ["/vbaProject", "/vbaProjectSignature", "/wordVbaData"];
    private static readonly string[] XlmRelationshipSuffixes = ["/xlMacrosheet", "/xlIntlMacrosheet"];

    // ActiveX controls load a COM class named by the document; none is safe in an uploaded file.
    private const string ActiveXContentTypeMarker = "activeX";
    private static readonly string[] ActiveXRelationshipSuffixes = ["/control", "/activeXControlBinary"];

    // Word converts the target of an altChunk (HTML, MHT, RTF, …) into document content when the file opens.
    private const string ImportedContentSegment = "aFChunk";

    // Executables, scripts, shortcuts, installers, disk images and macro-enabled Office types, anywhere in the package.
    private static readonly HashSet<string> DangerousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".drv", ".ocx",
        ".msi", ".msp", ".mst", ".msc", ".msix", ".msixbundle", ".appx", ".appxbundle", ".application", ".appref-ms", ".gadget",
        ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".wsc", ".ps1", ".psm1", ".psd1", ".sh",
        ".hta", ".sct", ".chm", ".jar", ".reg", ".inf", ".scf", ".lnk", ".url",
        ".library-ms", ".search-ms", ".searchconnector-ms", ".settingcontent-ms", ".diagcab",
        ".iso", ".img", ".vhd", ".vhdx", ".cab",
        ".xll", ".xla", ".xlam", ".ppam", ".docm", ".dotm", ".xlsm", ".xltm", ".pptm", ".potm", ".ppsm", ".sldm",
    };

    // Stream/storage names inside embedded OLE (CFB) objects. Matched as ASCII and UTF-16LE.
    private const string OleNativeStream = "\u0001Ole10Native";
    private const string EquationNativeStream = "Equation Native";
    private const string EncryptedPackageStream = "EncryptedPackage";
    private static readonly KeywordSet OleIndicators = new(
        ["_VBA_PROJECT", "VBAProject", "PROJECTwm", OleNativeStream, EquationNativeStream, EncryptedPackageStream]);

    /// <summary>Leading bytes that tell the formats in <see cref="Classify"/> apart.</summary>
    private const int MagicLength = 8;

    private readonly ArrayPool<byte> _pool;
    private readonly OfficeScanLimits _limits;

    public OfficePackageInspector(ArrayPool<byte> pool, OfficeScanLimits limits)
    {
        _pool = pool;
        _limits = limits;
    }

    /// <summary>Inspects the package. Requires a seekable stream.</summary>
    public async Task<OfficePackageVerdict> InspectAsync(Stream stream, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();

        var budget = new ScanBudget(_limits.MaxTotalUncompressedBytes);
        try
        {
            return await InspectPackageAsync(stream, depth: 0, budget, token).ConfigureAwait(false);
        }
        catch (ScanLimitExceededException ex)
        {
            return Threat(ex.Message);
        }
        catch (InvalidDataException)
        {
            return Threat("Package contains a corrupt or unreadable part.");
        }
        catch (XmlException)
        {
            return Threat("Package contains malformed XML.");
        }
    }

    /// <summary>
    /// Inspects a legacy .doc/.xls/.ppt file by its structure, together with the files embedded in it.
    /// Requires a seekable stream.
    /// </summary>
    public async Task<CompoundFileVerdict> InspectLegacyAsync(Stream stream, CancellationToken token)
    {
        var budget = new ScanBudget(_limits.MaxTotalUncompressedBytes);
        try
        {
            var verdict = await CompoundFileInspector.InspectAsync(stream, mustBeDocument: true, _limits.MaxEntries, _pool, token).ConfigureAwait(false);
            return await EmbeddedThreatAsync(verdict, depth: 0, budget, token).ConfigureAwait(false) is { } threat
                ? CompoundFileVerdict.Refused(threat)
                : verdict;
        }
        catch (ScanLimitExceededException ex)
        {
            return CompoundFileVerdict.Refused(ex.Message);
        }
        catch (Exception ex) when (ex is InvalidDataException or XmlException)
        {
            return CompoundFileVerdict.Refused("The file contains a corrupt or unreadable embedded object.");
        }
    }

    private async Task<OfficePackageVerdict> InspectPackageAsync(Stream stream, int depth, ScanBudget budget, CancellationToken token)
    {
        var preflight = ZipPreflight.Check(stream, _limits.MaxEntries, _pool, token);
        if (preflight != null)
            return Threat(preflight);

        using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        if (zip.Entries.Count > _limits.MaxEntries)
            return Threat("Package contains excessive number of parts.");

        // What each part turned out to be, by part name. The names must be unique before anything is looked up:
        // readers disagree on which of two equal names wins, so checks could run on one and Office use the other.
        var parts = new Dictionary<string, PartContent>(zip.Entries.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var entry in zip.Entries)
        {
            var partName = PackageModel.ToPartName(entry.FullName);
            if (partName.EndsWith(".piece", StringComparison.OrdinalIgnoreCase) && partName.Contains("/["))
                return Threat("Package stores a part in pieces, which is not supported.");
            if (!partName.EndsWith('/') && !parts.TryAdd(partName, PartContent.Other)) // "word/" is a folder, not a part
                return Threat("Package contains two parts with the same name.");
        }
        var importedParts = new List<string>();

        var contentTypesEntry = Find(zip, ContentTypesEntry);
        var rootRelsEntry = Find(zip, RootRelationshipsEntry);

        // The uploaded file itself must be an OPC package; embedded archives may be plain ZIPs.
        if (depth == 0 && (contentTypesEntry == null || rootRelsEntry == null))
            return Threat("Package is not a valid Office Open XML document.");

        PackageModel model = PackageModel.Empty;
        if (contentTypesEntry != null)
        {
            using var part = OpenBounded(contentTypesEntry, budget);
            model = PackageModel.ParseContentTypes(part);
        }

        var rootRelationships = new List<PackageRelationship>();
        if (rootRelsEntry != null)
        {
            using var part = OpenBounded(rootRelsEntry, budget);
            rootRelationships = PackageModel.ParseRelationships(part);
        }

        var packageThreat = ActiveContentTypeThreat(model) ?? RelationshipThreat(rootRelationships);
        if (packageThreat != null)
            return Threat(packageThreat);

        foreach (var entry in zip.Entries)
        {
            token.ThrowIfCancellationRequested();

            if (entry.Length > _limits.MaxPartBytes)
                return Threat("A package part exceeds the safety size limit.");

            var partName = PackageModel.ToPartName(entry.FullName);
            var nameThreat = MacroPartNameThreat(partName);
            if (nameThreat != null)
                return Threat(nameThreat);

            if (DangerousExtensions.Contains(Path.GetExtension(partName.TrimEnd('.', ' '))))
                return Threat(ExecutableMessage);

            if (entry == contentTypesEntry || entry == rootRelsEntry)
                continue;

            string? partThreat;
            if (partName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
            {
                using var part = OpenBounded(entry, budget);
                var relationships = PackageModel.ParseRelationships(part);
                partThreat = RelationshipThreat(relationships);
                foreach (var relationship in relationships)
                    if (EndsWithSegment(relationship.Type, ImportedContentSegment))
                        importedParts.Add(PackageModel.ResolveTarget(partName, relationship.Target));
            }
            else
            {
                (partThreat, parts[partName]) = await InspectPartContentAsync(entry, partName, model, depth, budget, token).ConfigureAwait(false);
            }

            if (partThreat != null)
                return Threat(partThreat);
        }

        // A nested Office package was inspected like the outer one. Nothing here understands the other formats Word
        // imports, and a target that cannot be found was not inspected at all: both are refused.
        foreach (var imported in importedParts)
            if (!parts.TryGetValue(imported, out var importedContent) || importedContent != PartContent.ZipArchive)
                return Threat(ImportedContentMessage);

        if (depth > 0)
            return new OfficePackageVerdict(null, OfficeDocumentKind.Unknown);

        // The main part is the target of the root officeDocument relationship (transitional or strict).
        var main = rootRelationships.FirstOrDefault(r => !r.IsExternal
            && r.Type.EndsWith("/officeDocument", StringComparison.OrdinalIgnoreCase));
        var kind = main.Type == null
            ? OfficeDocumentKind.Unknown
            : PackageModel.KindOf(model.ContentTypeOf(PackageModel.ResolveTarget("/_rels/.rels", main.Target)));

        return kind == OfficeDocumentKind.Unknown
            ? Threat("Package is not a recognised Word, Excel or PowerPoint document.")
            : new OfficePackageVerdict(null, kind);
    }

    /// <summary>Classifies a part by its leading bytes (never by its name) and inspects it accordingly.</summary>
    private async Task<(string? Threat, PartContent Content)> InspectPartContentAsync(ZipArchiveEntry entry, string partName, PackageModel model, int depth, ScanBudget budget, CancellationToken token)
    {
        await using var part = OpenBounded(entry, budget);
        var start = await part.PeekAsync(MagicLength, token).ConfigureAwait(false);

        var content = Classify(start.Span);
        if (content == PartContent.Other && LooksLikeXml(partName, model, start.Span))
            content = PartContent.Xml;

        switch (content)
        {
            case PartContent.Executable:
                return (ExecutableMessage, content);
            case PartContent.Rtf:
                return (RtfMessage, content);
            case PartContent.OleCompoundFile:
            case PartContent.ZipArchive:
                return (await InspectContainerAsync(part, content, depth, budget, token).ConfigureAwait(false), content);
            case PartContent.Xml when OfficeXmlContentScanner.Scan(part, token) is { } threat:
                return (threat, content);
        }
        await DrainAsync(part, token).ConfigureAwait(false);
        return (null, content);
    }

    private enum PartContent
    {
        Other,
        Executable,
        Rtf,
        OleCompoundFile,
        ZipArchive,
        Xml,
    }

    private async Task<string?> EmbeddedThreatAsync(CompoundFileVerdict verdict, int depth, ScanBudget budget, CancellationToken token)
    {
        foreach (var embedded in verdict.Embedded)
            if (await InspectEmbeddedObjectAsync(embedded, depth, budget, token).ConfigureAwait(false) is { } threat)
                return threat;
        return null;
    }

    private async Task<string?> InspectEmbeddedObjectAsync(EmbeddedObject embedded, int depth, ScanBudget budget, CancellationToken token)
    {
        await using var content = OpenBounded(embedded.Open(), embedded.StoredLength, budget);
        ReadOnlyMemory<byte> start;
        try
        {
            start = await content.PeekAsync(MagicLength, token).ConfigureAwait(false);
        }
        catch (InvalidDataException) when (embedded.IsGuess)
        {
            return null; // not compressed data, so not an object that Office could load
        }

        return Classify(start.Span) switch
        {
            PartContent.Rtf => RtfMessage,
            var kind and (PartContent.OleCompoundFile or PartContent.ZipArchive)
                => await InspectContainerAsync(content, kind, depth, budget, token).ConfigureAwait(false),
            _ => null,
        };
    }

    /// <summary>Inspects a file inside the file: an OOXML package, a plain ZIP or an OLE compound file.</summary>
    private async Task<string?> InspectContainerAsync(BoundedReadStream content, PartContent kind, int depth, ScanBudget budget, CancellationToken token)
    {
        if (++depth > _limits.MaxNestedPackageDepth)
            return "Embedded packages are nested too deeply.";

        // Both formats need random access; the copy is bounded by the part limit and the shared budget.
        using var copy = new MemoryStream();
        // Not Stream.CopyToAsync: its pooled buffer goes back to the shared pool uncleared.
        await PooledChunkReader.ReadAsync(
            content, _pool, overlap: 0, long.MaxValue,
            (window, _) => { copy.Write(window); return false; },
            token).ConfigureAwait(false);
        copy.Position = 0;

        if (kind == PartContent.OleCompoundFile)
            return await InspectEmbeddedOleAsync(copy, depth, budget, token).ConfigureAwait(false);
        var nested = await InspectPackageAsync(copy, depth, budget, token).ConfigureAwait(false);
        return nested.Threat == null ? null : $"Embedded package rejected: {nested.Threat}";
    }

    private async Task<string?> InspectEmbeddedOleAsync(MemoryStream copy, int depth, ScanBudget budget, CancellationToken token)
    {
        var verdict = await CompoundFileInspector.InspectAsync(copy, mustBeDocument: false, _limits.MaxEntries, _pool, token).ConfigureAwait(false);
        if (verdict.Status == CompoundFileStatus.Encrypted)
            return EncryptedOleMessage;
        if (verdict.Threat != null)
            return verdict.Threat;

        // Names left in unused sectors are not part of the structure, but a repaired file could bring them back.
        return OleIndicators.FindFirst(copy.GetBuffer().AsSpan(0, (int)copy.Length)) switch
        {
            null when verdict.Status == CompoundFileStatus.Unreadable => UnreadableOleMessage,
            null => await EmbeddedThreatAsync(verdict, depth, budget, token).ConfigureAwait(false),
            OleNativeStream => OlePackageMessage,
            EquationNativeStream => EquationMessage,
            EncryptedPackageStream => EncryptedOleMessage,
            _ => VbaMessage,
        };
    }

    private static ReadOnlySpan<byte> ElfMagic => [0x7F, 0x45, 0x4C, 0x46];

    private static ReadOnlySpan<byte> ShortcutMagic => [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];

    /// <summary>
    /// A part is parsed as XML when its declared content type or extension says so, or when it starts like XML,
    /// so renaming a part cannot hide markup that Office would still load.
    /// </summary>
    private static bool LooksLikeXml(string partName, PackageModel model, ReadOnlySpan<byte> header)
    {
        var contentType = model.ContentTypeOf(partName);
        if (contentType != null && (contentType.EndsWith("+xml", StringComparison.OrdinalIgnoreCase)
                                    || contentType.EndsWith("/xml", StringComparison.OrdinalIgnoreCase)))
            return true;

        var extension = Path.GetExtension(partName);
        if (extension.Equals(".xml", StringComparison.OrdinalIgnoreCase) || extension.Equals(".vml", StringComparison.OrdinalIgnoreCase))
            return true;

        if (header.StartsWith(Utf16LittleEndianBom) || header.StartsWith(Utf16BigEndianBom))
            return true;
        if (header.StartsWith(Utf8Bom))
            header = header[3..];
        header = header.TrimStart(" \t\r\n"u8);
        return !header.IsEmpty && header[0] == (byte)'<';
    }

    private static ReadOnlySpan<byte> Utf8Bom => [0xEF, 0xBB, 0xBF];

    private static ReadOnlySpan<byte> Utf16LittleEndianBom => [0xFF, 0xFE];

    private static ReadOnlySpan<byte> Utf16BigEndianBom => [0xFE, 0xFF];

    private static PartContent Classify(ReadOnlySpan<byte> header)
    {
        if (header.StartsWith("MZ"u8) || header.StartsWith(ElfMagic) || header.StartsWith(ShortcutMagic))
            return PartContent.Executable;                                       // PE, ELF, Windows shortcut
        if (header.Length >= 4
            && System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(header) is
                0xFEEDFACE or 0xFEEDFACF or 0xCEFAEDFE or 0xCFFAEDFE or 0xCAFEBABE)
            return PartContent.Executable;                                       // Mach-O, fat binary / Java class
        if (FileMagic.IsRtf(header))
            return PartContent.Rtf;
        if (FileMagic.IsCompoundFile(header))
            return PartContent.OleCompoundFile;
        if (FileMagic.IsZip(header))
            return PartContent.ZipArchive;
        return PartContent.Other;
    }

    private static string? ActiveContentTypeThreat(PackageModel model)
    {
        foreach (var contentType in model.AllContentTypes)
        {
            if (XlmContentTypeMarkers.Any(m => contentType.Contains(m, StringComparison.OrdinalIgnoreCase)))
                return XlmMessage;
            if (VbaContentTypeMarkers.Any(m => contentType.Contains(m, StringComparison.OrdinalIgnoreCase)))
                return VbaMessage;
            if (contentType.Contains(ActiveXContentTypeMarker, StringComparison.OrdinalIgnoreCase))
                return ActiveXMessage;
        }
        return null;
    }

    private static string? RelationshipThreat(IEnumerable<PackageRelationship> relationships)
    {
        foreach (var relationship in relationships)
            if (RelationshipThreat(relationship) is { } threat)
                return threat;
        return null;
    }

    private static string? RelationshipThreat(PackageRelationship relationship)
    {
        var type = relationship.Type;
        if (XlmRelationshipSuffixes.Any(x => type.EndsWith(x, StringComparison.OrdinalIgnoreCase)))
            return XlmMessage;
        if (VbaRelationshipSuffixes.Any(x => type.EndsWith(x, StringComparison.OrdinalIgnoreCase)))
            return VbaMessage;
        if (ActiveXRelationshipSuffixes.Any(x => type.EndsWith(x, StringComparison.OrdinalIgnoreCase)))
            return ActiveXMessage;

        var target = LinkRules.Classify(relationship.Target);
        bool templateOrFrame = EndsWithSegment(type, "attachedTemplate")
            || EndsWithSegment(type, "frame")
            || EndsWithSegment(type, "subDocument");

        if (relationship.IsExternal)
        {
            if (target == LinkThreat.NetworkPath)
                return "External relationship to a UNC path (NTLM credential-leak risk) detected.";

            // Remote templates, frames and sub-documents are fetched when the file opens (CVE-2021-40444 class).
            if (templateOrFrame)
                return "Remote template, frame or sub-document relationship detected.";
            if (EndsWithSegment(type, ImportedContentSegment))
                return ImportedContentMessage;
            if (EndsWithSegment(type, "oleObject"))
                return "External OLE object relationship detected.";

            if (target == LinkThreat.Scheme)
                return "External relationship uses a suspicious URI scheme or protocol handler.";
        }
        else if (templateOrFrame && target != LinkThreat.None)
        {
            // A template/frame relationship not marked external but still carrying an off-package target.
            return "Template, frame or sub-document relationship with a suspicious target detected.";
        }

        return null;
    }

    private static bool EndsWithSegment(string relationshipType, string segment)
        => relationshipType.EndsWith("/" + segment, StringComparison.OrdinalIgnoreCase)
            || relationshipType.Equals(segment, StringComparison.OrdinalIgnoreCase);

    private static string? MacroPartNameThreat(string name)
    {
        if (name.EndsWith("/vbaProject.bin", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith("/vbaProjectSignature.bin", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith("/vbaData.xml", StringComparison.OrdinalIgnoreCase))
            return VbaMessage;
        if (name.Contains("/macrosheets/", StringComparison.OrdinalIgnoreCase))
            return XlmMessage;
        return null;
    }

    private static OfficePackageVerdict Threat(string message) => new(message, OfficeDocumentKind.Unknown);

    private static ZipArchiveEntry? Find(ZipArchive zip, string name)
        => zip.Entries.FirstOrDefault(e => string.Equals(e.FullName, name, StringComparison.OrdinalIgnoreCase));

    private BoundedReadStream OpenBounded(ZipArchiveEntry entry, ScanBudget budget)
        => OpenBounded(entry.Open(), entry.CompressedLength, budget);

    private BoundedReadStream OpenBounded(Stream content, long storedLength, ScanBudget budget)
        => new(content, _limits.MaxPartBytes, budget, storedLength,
            _limits.MaxCompressionRatio, _limits.CompressionRatioThresholdBytes);

    private async Task DrainAsync(ZipArchiveEntry entry, ScanBudget budget, CancellationToken token)
    {
        await using var part = OpenBounded(entry, budget);
        await DrainAsync(part, token).ConfigureAwait(false);
    }

    /// <summary>Reads the rest of a part so every decompressed byte is counted against the limits.</summary>
    private Task DrainAsync(Stream part, CancellationToken token)
        => PooledChunkReader.ReadAsync(part, _pool, overlap: 0, long.MaxValue, static (_, _) => false, token);
}
