using System.Globalization;

namespace DocuTrust.Core.Scanning;

/// <summary>Why a link target is not acceptable.</summary>
internal enum LinkThreat
{
    None,

    /// <summary>A UNC path (<c>\\host\share</c>, in any slash style): opening it can leak NTLM credentials.</summary>
    NetworkPath,

    /// <summary>A script, local file, drive letter or protocol handler instead of a web, mail or phone link.</summary>
    Scheme,
}

/// <summary>
/// The one rule for link targets, shared by PDF actions, OOXML relationships and Word field codes, so a trick that is
/// refused in one format cannot be used in another. A target is judged the way Windows and browsers read it, not the
/// way it is spelled: white space, control and invisible characters are ignored, <c>\</c> and <c>/</c> are equal, and
/// percent-encoding is undone.
/// </summary>
internal static class LinkRules
{
    /// <summary>Enough to hold any real scheme; only the beginning of a target decides what it opens.</summary>
    private const int MaxHead = 256;

    /// <summary>Schemes that open a browser, a mail client or a dialler and nothing else.</summary>
    private static readonly string[] SafeSchemes = ["http", "https", "mailto", "tel"];

    /// <summary>The rule for links a person follows: only the safe schemes and relative links pass.</summary>
    public static LinkThreat Classify(string target)
    {
        var threat = Judge(Read(target));
        return threat == LinkThreat.None && target.Contains('%') ? Judge(Read(Decode(target))) : threat;
    }

    /// <summary>True for a network share or any URI, http included; a path on a local drive is neither.</summary>
    public static bool IsRemote(string target) => Matches(target, static r => r.IsNetworkPath || r.Scheme is { Length: > 1 });

    /// <summary>True for a file on a network share: a UNC path or a <c>file:</c> URI.</summary>
    public static bool IsNetworkFile(string target)
        => Matches(target, static r => r.IsNetworkPath || "file".Equals(r.Scheme, StringComparison.OrdinalIgnoreCase));

    private static bool Matches(string target, Func<Reading, bool> test)
        => test(Read(target)) || (target.Contains('%') && test(Read(Decode(target))));

    /// <summary>"%5C%5Chost%5Cshare" and "file%3A//host" become dangerous once the reader decodes them.</summary>
    private static string Decode(string target)
        => Uri.UnescapeDataString(target.Length > MaxHead * 3 ? target[..(MaxHead * 3)] : target);

    private static LinkThreat Judge(Reading reading)
    {
        if (reading.IsNetworkPath)
            return LinkThreat.NetworkPath;
        if (reading.IsInvisible)
            return LinkThreat.Scheme; // nothing to judge, yet something is there
        // A single letter is a drive ("C:\..."), which is not a safe scheme either.
        return reading.Scheme == null || SafeSchemes.Contains(reading.Scheme, StringComparer.OrdinalIgnoreCase)
            ? LinkThreat.None
            : LinkThreat.Scheme;
    }

    /// <summary>What the beginning of a target says about where it leads.</summary>
    private readonly record struct Reading(bool IsNetworkPath, bool IsInvisible, string? Scheme);

    private static Reading Read(string target)
    {
        Span<char> buffer = stackalloc char[MaxHead];
        int length = 0;
        foreach (char c in target)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format)
                continue;
            buffer[length++] = c;
            if (length == buffer.Length)
                break;
        }

        var head = buffer[..length];
        if (head.IsEmpty)
            return new Reading(false, IsInvisible: target.Length > 0, null);

        // "\\host", "//host", "/\host" and "\/host" all reach the same share. One backslash is refused as well:
        // no web link starts with it, and it may be what is left of an escaped pair.
        if (head[0] == '\\' || (head.Length > 1 && head[0] == '/' && head[1] is '/' or '\\'))
            return new Reading(IsNetworkPath: true, false, null);

        // Otherwise relative, for example "page.html?x=a:b" or "#Sheet1!A1".
        int colon = head.IndexOf(':');
        return new Reading(false, false, colon > 0 && IsScheme(head[..colon]) ? head[..colon].ToString() : null);
    }

    private static bool IsScheme(ReadOnlySpan<char> text)
    {
        if (!char.IsAsciiLetter(text[0]))
            return false;
        foreach (char c in text)
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '-' or '.'))
                return false;
        return true;
    }
}
