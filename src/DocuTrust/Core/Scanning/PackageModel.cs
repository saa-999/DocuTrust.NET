using System.Xml;

namespace DocuTrust.Core.Scanning;

internal enum OfficeDocumentKind
{
    Unknown,
    Word,
    Excel,
    PowerPoint,
}

/// <summary>Outcome of <see cref="OfficePackageInspector"/>: a threat message (null when clean) and the document kind.</summary>
internal readonly record struct OfficePackageVerdict(string? Threat, OfficeDocumentKind Kind);

/// <summary>One relationship as written in a <c>.rels</c> part (raw, unresolved).</summary>
internal readonly record struct PackageRelationship(string Type, string Target, bool IsExternal);

/// <summary>Content types of an OPC package, resolved the way Office resolves them (Override first, then Default).</summary>
internal sealed class PackageModel
{
    private readonly Dictionary<string, string> _defaults = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>A package without <c>[Content_Types].xml</c> (only valid for embedded archives).</summary>
    public static PackageModel Empty => new();

    private readonly Dictionary<string, string> _overrides = new(StringComparer.OrdinalIgnoreCase);

    public IEnumerable<string> AllContentTypes => _defaults.Values.Concat(_overrides.Values);

    /// <summary>
    /// Normalises a ZIP entry name or relationship target to an OPC part name ("/word/document.xml"). Slash style and
    /// percent-encoding do not make a different part, so they are undone here, once, for every check.
    /// </summary>
    public static string ToPartName(string name)
    {
        var normalized = Uri.UnescapeDataString(name.Trim()).Replace('\\', '/');
        return normalized.StartsWith('/') ? normalized : "/" + normalized;
    }

    /// <summary>
    /// The part a relationship points to, resolved against the part that owns the <c>.rels</c> file: a target in
    /// "/word/_rels/document.xml.rels" is relative to "/word/".
    /// </summary>
    public static string ResolveTarget(string relationshipsPartName, string target)
    {
        var path = Uri.UnescapeDataString(target.Trim()).Replace('\\', '/');
        if (!path.StartsWith('/'))
        {
            int folder = relationshipsPartName.LastIndexOf("/_rels/", StringComparison.OrdinalIgnoreCase);
            path = relationshipsPartName[..(Math.Max(folder, 0) + 1)] + path;
        }

        var segments = new List<string>();
        foreach (var segment in path.Split('/'))
        {
            if (segment == ".." && segments.Count > 0)
                segments.RemoveAt(segments.Count - 1);
            else if (segment is not ("" or "." or ".."))
                segments.Add(segment);
        }
        return "/" + string.Join('/', segments);
    }

    public string? ContentTypeOf(string partName)
    {
        if (_overrides.TryGetValue(partName, out var type))
            return type;

        var extension = Path.GetExtension(partName);
        return extension.Length > 1 && _defaults.TryGetValue(extension[1..], out type) ? type : null;
    }

    public static PackageModel ParseContentTypes(Stream stream)
    {
        var model = new PackageModel();
        using var reader = SafeXml.Create(stream);
        while (reader.Read())
        {
            if (reader.NodeType != XmlNodeType.Element)
                continue;

            var contentType = reader.GetAttribute("ContentType")?.Trim();
            if (contentType == null)
                continue;

            if (reader.LocalName == "Default" && reader.GetAttribute("Extension") is { } extension)
                model._defaults[extension.Trim().TrimStart('.')] = contentType;
            else if (reader.LocalName == "Override" && reader.GetAttribute("PartName") is { } partName)
                model._overrides[ToPartName(partName)] = contentType;
        }
        return model;
    }

    public static List<PackageRelationship> ParseRelationships(Stream stream)
    {
        var relationships = new List<PackageRelationship>();
        using var reader = SafeXml.Create(stream);
        while (reader.Read())
        {
            if (reader.NodeType != XmlNodeType.Element || reader.LocalName != "Relationship")
                continue;

            relationships.Add(new PackageRelationship(
                reader.GetAttribute("Type")?.Trim() ?? string.Empty,
                reader.GetAttribute("Target") ?? string.Empty,
                // Anything that is not plainly "Internal" gets the stricter checks for external targets.
                !(reader.GetAttribute("TargetMode")?.Trim() ?? "Internal").Equals("Internal", StringComparison.OrdinalIgnoreCase)));
        }
        return relationships;
    }

    /// <summary>Maps the main part's content type to a document kind (transitional, strict and macro-enabled variants).</summary>
    public static OfficeDocumentKind KindOf(string? mainContentType)
    {
        if (mainContentType == null)
            return OfficeDocumentKind.Unknown;
        if (mainContentType.Contains("wordprocessingml", StringComparison.OrdinalIgnoreCase)
            || mainContentType.StartsWith("application/vnd.ms-word", StringComparison.OrdinalIgnoreCase))
            return OfficeDocumentKind.Word;
        if (mainContentType.Contains("spreadsheetml", StringComparison.OrdinalIgnoreCase)
            || mainContentType.StartsWith("application/vnd.ms-excel", StringComparison.OrdinalIgnoreCase))
            return OfficeDocumentKind.Excel;
        if (mainContentType.Contains("presentationml", StringComparison.OrdinalIgnoreCase)
            || mainContentType.StartsWith("application/vnd.ms-powerpoint", StringComparison.OrdinalIgnoreCase))
            return OfficeDocumentKind.PowerPoint;
        return OfficeDocumentKind.Unknown;
    }
}
