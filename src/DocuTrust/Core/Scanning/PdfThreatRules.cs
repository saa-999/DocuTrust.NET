using UglyToad.PdfPig.Tokens;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Rules applied to every PDF dictionary the scanner inspects. Names are compared case-insensitively (stricter
/// than ISO 32000, which is case-sensitive) so case variants cannot slip past. PdfPig has already decoded
/// <c>#xx</c> escapes in names. Messages are constant text: no attacker-controlled value is echoed.
/// </summary>
internal static class PdfThreatRules
{
    private static readonly Dictionary<string, string> DangerousKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        ["JS"] = "JavaScript code (/JS) detected.",
        ["JavaScript"] = "JavaScript name tree detected.",
        ["AA"] = "Automatic trigger (/AA additional actions) detected.",
        ["XFA"] = "XFA form (scriptable) detected.",
        ["EmbeddedFiles"] = "Embedded files (payload carrier) detected.",
        ["EF"] = "Embedded file specification (/EF) detected.",
        ["RichMediaContent"] = "RichMedia content detected.",
        ["RichMediaSettings"] = "RichMedia content detected.",
    };

    private static readonly Dictionary<string, string> DangerousActions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["JavaScript"] = "Embedded JavaScript detected.",
        ["JS"] = "Embedded JavaScript detected.",
        ["Launch"] = "External process launch command (/Launch) detected.",
        ["GoToR"] = "Remote resource action (/GoToR) detected.",
        ["ImportData"] = "Remote resource action (/ImportData) detected.",
        ["GoToE"] = "Embedded-document action (/GoToE) detected.",
        ["SubmitForm"] = "Form submission action (/SubmitForm) detected.",
        ["Rendition"] = "Multimedia action (/Rendition) detected.",
        ["RichMediaExecute"] = "Multimedia action (/RichMediaExecute) detected.",
        ["Sound"] = "Multimedia action (/Sound) detected.",
        ["Movie"] = "Multimedia action (/Movie) detected.",
    };

    private static readonly Dictionary<string, string> DangerousSubtypes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["FileAttachment"] = "File attachment annotation detected.",
        ["RichMedia"] = "Active annotation (/RichMedia) detected.",
        ["Screen"] = "Active annotation (/Screen) detected.",
        ["Movie"] = "Active annotation (/Movie) detected.",
        ["Sound"] = "Active annotation (/Sound) detected.",
        ["3D"] = "Active annotation (/3D) detected.",
    };

    /// <summary>
    /// Returns a constant threat message for the first rule the dictionary breaks, or null. Values that decide a
    /// verdict are resolved first, so storing them in their own object does not hide them.
    /// </summary>
    public static string? Inspect(DictionaryToken dictionary, PdfObjectResolver resolver)
    {
        foreach (var (key, value) in dictionary.Data)
        {
            if (DangerousKeys.TryGetValue(key, out var keyThreat))
                return keyThreat;

            var threat = key.ToUpperInvariant() switch
            {
                "S" => ActionThreat(NameOf(resolver.Resolve(value)), dictionary),
                "SUBTYPE" => NameOf(resolver.Resolve(value)) is { } subtype ? DangerousSubtypes.GetValueOrDefault(subtype) : null,
                "TYPE" when string.Equals(NameOf(resolver.Resolve(value)), "EmbeddedFile", StringComparison.OrdinalIgnoreCase)
                    => "Embedded file stream detected.",
                "URI" => UriThreat(resolver.Resolve(value)),
                "BASE" when TextOf(resolver.Resolve(value)) is { } baseUri && LinkRules.Classify(baseUri) != LinkThreat.None
                    => "Document base URI turns relative links into file or script targets.",
                "F" or "UF" when TextOf(resolver.Resolve(value)) is { } path && LinkRules.Classify(path) == LinkThreat.NetworkPath
                    => "File specification on a network share (NTLM credential-leak risk) detected.",
                _ => null,
            };
            if (threat != null)
                return threat;
        }
        return null;
    }

    private static string? ActionThreat(string? type, DictionaryToken action)
    {
        if (type == null)
            return null;
        if (DangerousActions.TryGetValue(type, out var threat))
            return threat;
        // A thread action normally jumps inside the document; with /F it opens another file.
        if (type.Equals("Thread", StringComparison.OrdinalIgnoreCase) && action.Data.Keys.Any(k => k.Equals("F", StringComparison.OrdinalIgnoreCase)))
            return "Remote resource action (/Thread to another file) detected.";
        return null;
    }

    private static string? UriThreat(IToken? value)
    {
        switch (value)
        {
            case null:                // a missing object is the null object: there is no target
            case DictionaryToken:     // the catalog's /URI dictionary; its /Base is checked on its own
                return null;
            default:
                // Anything that is not text cannot be checked, so it is refused as well.
                return TextOf(value) is { } uri && LinkRules.Classify(uri) == LinkThreat.None
                    ? null
                    : "URI action with a script, file, UNC or non-web scheme detected.";
        }
    }

    private static string? NameOf(IToken? token) => token is NameToken name ? name.Data : TextOf(token);

    private static string? TextOf(IToken? token) => token switch
    {
        StringToken text => text.Data,
        HexToken hex => hex.Data,
        _ => null,
    };
}
