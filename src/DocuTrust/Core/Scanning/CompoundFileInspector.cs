using System.Buffers;
using System.IO.Compression;

namespace DocuTrust.Core.Scanning;

internal enum CompoundFileStatus
{
    /// <summary>The structure could not be followed, so nothing can be said about the content.</summary>
    Unreadable,

    Encrypted,

    /// <summary>The rules ran on the whole structure; <see cref="CompoundFileVerdict.Threat"/> has their result.</summary>
    Inspected,
}

/// <summary>A file stored inside a compound file, still to be inspected by the caller.</summary>
/// <param name="Open">Opens the content, decompressed.</param>
/// <param name="StoredLength">Its size inside the compound file, for the compression-ratio limit.</param>
/// <param name="IsGuess">True when it was found by its signature alone and may turn out to be something else.</param>
internal readonly record struct EmbeddedObject(Func<Stream> Open, long StoredLength, bool IsGuess);

/// <summary>Outcome of <see cref="CompoundFileInspector"/>.</summary>
internal readonly record struct CompoundFileVerdict(CompoundFileStatus Status, string? Threat, IReadOnlyList<EmbeddedObject> Embedded)
{
    public static CompoundFileVerdict Unreadable => new(CompoundFileStatus.Unreadable, null, []);
    public static CompoundFileVerdict Encrypted => new(CompoundFileStatus.Encrypted, null, []);
    public static CompoundFileVerdict Refused(string threat) => new(CompoundFileStatus.Inspected, threat, []);
}

/// <summary>
/// Finds active content in legacy Office files and OLE objects by their structure: which storages and streams exist,
/// what class an object belongs to, and what the Word, Excel and PowerPoint streams say about macros and links.
/// Text searches miss content that is compressed or named differently; these rules look where Office looks.
/// </summary>
internal static class CompoundFileInspector
{
    private const string VbaMessage = "VBA macros detected in an OLE compound file.";
    private const string ActiveXMessage = "ActiveX control detected in an OLE compound file.";
    private const string PackageMessage = "OLE Package object (file carrier) detected in an OLE compound file.";
    private const string EquationMessage = "Equation Editor object detected in an OLE compound file.";
    private const string LinkMessage = "Linked OLE object (loads another file) detected.";
    private const string ClassMessage = "OLE object of a class that is known to be abused detected.";

    private static readonly HashSet<string> DocumentStreams = new(StringComparer.OrdinalIgnoreCase)
    {
        "WordDocument", "Workbook", "Book", "PowerPoint Document",
    };

    // Compound file names are compared without regard to case, by Office as well (MS-CFB §2.6.4).
    private static readonly Dictionary<string, string> ForbiddenNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["VBA"] = VbaMessage,
        ["Macros"] = VbaMessage,
        ["_VBA_PROJECT"] = VbaMessage,
        ["_VBA_PROJECT_CUR"] = VbaMessage,
        ["PROJECTwm"] = VbaMessage,
        ["Ctls"] = ActiveXMessage,
        ["\u0003OCXNAME"] = ActiveXMessage,
        ["\u0003OCXDATA"] = ActiveXMessage,
        ["\u0001Ole10Native"] = PackageMessage,
        ["Equation Native"] = EquationMessage,
    };

    // Classes that run, load or carry something else, or whose handlers have a history of memory corruption.
    private static readonly Dictionary<Guid, string> ForbiddenClasses = new()
    {
        [new("0002CE02-0000-0000-C000-000000000046")] = EquationMessage, // Equation 3.0
        [new("00021700-0000-0000-C000-000000000046")] = EquationMessage, // Equation 2.0
        [new("0003000C-0000-0000-C000-000000000046")] = PackageMessage,
        [new("F20DA720-C02F-11CE-927B-0800095AE340")] = PackageMessage,
        [new("00000300-0000-0000-C000-000000000046")] = LinkMessage,     // StdOleLink
        [new("79EAC9E0-BAF9-11CE-8C82-00AA004BA90B")] = LinkMessage,     // URL moniker
        [new("ECABB0C7-7F19-11D2-978E-0000F8757E2A")] = LinkMessage,     // SOAP moniker
        [new("06290BD0-48AA-11D2-8432-006008C3FBFC")] = ClassMessage,    // Windows Script Component
        [new("06290BD3-48AA-11D2-8432-006008C3FBFC")] = ClassMessage,    // script moniker
        [new("25336920-03F9-11CF-8FD0-00AA00686F13")] = ClassMessage,    // HTML document
        [new("3050F4D8-98B5-11CF-BB82-00AA00BDCE0B")] = ClassMessage,    // HTML application
        [new("8856F961-340A-11D0-A96B-00C04FD705A2")] = ClassMessage,    // Shell.Explorer.2
        [new("EAB22AC3-30C1-11CF-A7EB-0000C05BAE0B")] = ClassMessage,    // Shell.Explorer.1
        [new("D27CDB6E-AE6D-11CF-96B8-444553540000")] = ClassMessage,    // Flash
        [new("BDD1F04B-858B-11D1-B16A-00C0F0283628")] = ClassMessage,    // MSCOMCTL ListView
        [new("996BF5E0-8044-4650-ADEB-0B013914E99C")] = ClassMessage,    // MSCOMCTL ListView
        [new("C74190B6-8589-11D1-B16A-00C0F0283628")] = ClassMessage,    // MSCOMCTL TreeView
        [new("9181DC5F-E07D-418A-ACA6-8EEA1ECB8E9E")] = ClassMessage,    // MSCOMCTL TreeView
    };

    /// <param name="stream">The compound file; it must be seekable and stay open while embedded objects are read.</param>
    /// <param name="mustBeDocument">True for an upload, which has to be a Word, Excel or PowerPoint file.</param>
    /// <param name="maxEmbedded">More embedded objects than this are refused.</param>
    /// <param name="pool">Buffers for the content scans.</param>
    /// <param name="token">Cancels the inspection.</param>
    public static async Task<CompoundFileVerdict> InspectAsync(
        Stream stream, bool mustBeDocument, int maxEmbedded, ArrayPool<byte> pool, CancellationToken token)
    {
        try
        {
            return await InspectCoreAsync(new CompoundFile(stream, token), mustBeDocument, maxEmbedded, pool, token).ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            return CompoundFileVerdict.Unreadable;
        }
    }

    private static async Task<CompoundFileVerdict> InspectCoreAsync(
        CompoundFile file, bool mustBeDocument, int maxEmbedded, ArrayPool<byte> pool, CancellationToken token)
    {
        // A password-protected .docx/.xlsx/.pptx is a compound file with these two streams around the ciphertext.
        if (file.Entries.Any(e => IsNamed(e, "EncryptedPackage") || IsNamed(e, "EncryptionInfo")))
            return CompoundFileVerdict.Encrypted;
        if (mustBeDocument && !file.Entries.Any(e => !e.IsStorage && DocumentStreams.Contains(e.Name)))
            return CompoundFileVerdict.Refused("The file is not a recognised Word, Excel or PowerPoint document.");

        foreach (var entry in file.Entries)
        {
            if (ForbiddenNames.TryGetValue(entry.Name, out var nameThreat))
                return CompoundFileVerdict.Refused(nameThreat);
            if (entry.IsStorage && ForbiddenClasses.TryGetValue(entry.ClassId, out var classThreat))
                return CompoundFileVerdict.Refused(classThreat);
        }

        var embedded = new List<EmbeddedObject>();
        foreach (var entry in file.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (entry.IsStorage)
                continue;

            var finding = LegacyFinding.None;
            if (IsNamed(entry, "WordDocument"))
                finding = await LegacyWordRules.InspectAsync(file.Open(entry), pool, token).ConfigureAwait(false);
            else if (IsNamed(entry, "Workbook") || IsNamed(entry, "Book"))
                finding = LegacyExcelRules.Inspect(file.Open(entry), token);
            else if (IsNamed(entry, "Current User"))
                finding = LegacyPowerPointRules.InspectCurrentUser(file.Open(entry));
            else if (IsNamed(entry, "PowerPoint Document"))
                finding = await LegacyPowerPointRules.InspectAsync(file.Open(entry), embedded, maxEmbedded, pool, token).ConfigureAwait(false);
            else if (IsNamed(entry, "\u0001Ole") && IsLink(file.Open(entry)))
                finding = LegacyFinding.Refused(LinkMessage);
            else if (HoldsFile(file, entry))
                embedded.Add(new EmbeddedObject(() => file.Open(entry), entry.Size, IsGuess: false));

            if (finding.IsEncrypted)
                return CompoundFileVerdict.Encrypted;
            if (finding.Threat != null)
                return CompoundFileVerdict.Refused(finding.Threat);
            if (embedded.Count > maxEmbedded)
                return CompoundFileVerdict.Refused("The file contains too many embedded objects.");
        }
        return new CompoundFileVerdict(CompoundFileStatus.Inspected, null, embedded);
    }

    private static bool IsNamed(CompoundFileEntry entry, string name) => entry.Name.Equals(name, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The "\1Ole" stream says whether an object is embedded or linked (MS-OLEDS §2.3.3): bit 0 of its flags. The
    /// class of a moniker, which names what a link opens, is looked for as well in case the flag was cleared.
    /// </summary>
    private static bool IsLink(CompoundFileStream stream)
    {
        var data = new byte[Math.Min(stream.Length, 4096)];
        stream.ReadExactly(data);
        if (data.Length >= 8 && (data[4] & 1) != 0)
            return true;
        for (int i = 0; i + 16 <= data.Length; i++)
            if (ForbiddenClasses.ContainsKey(new Guid(data.AsSpan(i, 16))))
                return true;
        return false;
    }

    /// <summary>True for a stream that is itself a ZIP, compound or RTF file, such as the "Package" of an embedded .docx.</summary>
    private static bool HoldsFile(CompoundFile file, CompoundFileEntry entry)
    {
        Span<byte> start = stackalloc byte[8];
        start = start[..file.ReadStart(entry, start)];
        return FileMagic.IsZip(start) || FileMagic.IsCompoundFile(start) || FileMagic.IsRtf(start);
    }
}

/// <summary>What the rules of one legacy format found.</summary>
internal readonly record struct LegacyFinding(string? Threat, bool IsEncrypted)
{
    public static LegacyFinding None => default;
    public static LegacyFinding Encrypted => new(null, true);
    public static LegacyFinding Refused(string threat) => new(threat, false);
}

/// <summary>Leading bytes of the container formats that need an inspection of their own.</summary>
internal static class FileMagic
{
    public static bool IsZip(ReadOnlySpan<byte> start) => start.StartsWith("PK\x03\x04"u8);

    public static bool IsRtf(ReadOnlySpan<byte> start) => start.StartsWith("{\\rt"u8);

    public static bool IsCompoundFile(ReadOnlySpan<byte> start)
        => start.StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
}
