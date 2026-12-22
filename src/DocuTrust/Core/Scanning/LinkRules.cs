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

    public static LinkThreat Classify(string target)
    {
        var threat = ClassifyLiteral(target);
        if (threat != LinkThreat.None || !target.Contains('%'))
            return threat;

        // "%5C%5Chost%5Cshare" and "file%3A//host" become dangerous once the reader decodes them.
        var head = target.Length > MaxHead * 3 ? target[..(MaxHead * 3)] : target;
        return ClassifyLiteral(Uri.UnescapeDataString(head));
    }

    private static LinkThreat ClassifyLiteral(string target)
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
            return target.Length == 0 ? LinkThreat.None : LinkThreat.Scheme; // only invisible characters

        // "\\host", "//host", "/\host" and "\/host" all reach the same share; "\name" is a local path.
        if (head[0] == '\\' || (head.Length > 1 && head[0] == '/' && head[1] is '/' or '\\'))
            return LinkThreat.NetworkPath;

        int colon = head.IndexOf(':');
        if (colon <= 0 || !IsScheme(head[..colon]))
            return LinkThreat.None; // relative, for example "page.html?x=a:b" or "#Sheet1!A1"

        // A single letter is a drive ("C:\..."), which is not a safe scheme either.
        foreach (var safe in SafeSchemes)
            if (head[..colon].Equals(safe, StringComparison.OrdinalIgnoreCase))
                return LinkThreat.None;
        return LinkThreat.Scheme;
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
