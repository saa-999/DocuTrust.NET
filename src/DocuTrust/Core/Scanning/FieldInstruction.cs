using System.Text;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Judges one complete Word field instruction, such as <c>INCLUDEPICTURE "https://…" \d</c> (ISO/IEC 29500-1 §17.16).
/// Fields that fetch a file get the same link rules as relationships, so a target refused there is refused here.
/// </summary>
internal static class FieldInstruction
{
    /// <summary>Stands for a nested field inside the instruction, whose result is not known until Word runs it.</summary>
    internal const char NestedFieldMarker = '\u0001';

    private const string DdeMessage = "DDE/DDEAUTO field code detected.";
    private const string DatabaseMessage = "DATABASE field code (external data source) detected.";
    private const string DynamicTypeMessage = "Field code whose type is computed by a nested field (obfuscation) detected.";
    private const string DynamicTargetMessage = "Field code whose link target is computed by a nested field detected.";
    private const string TargetMessage = "Field code that opens a network path, a script or remote content detected.";
    private const string CutOffMessage = "Field code that is too long to inspect detected.";

    private const string Quotes = "\"\u201C\u201D"; // Word accepts typographic quotes as well

    /// <summary>How one kind of field names its target.</summary>
    /// <param name="Arguments">How many leading arguments can hold the target.</param>
    /// <param name="ValueSwitches">
    /// Switches followed by a value of their own. Any other switch stands alone, so what follows it is an argument:
    /// taking it for a switch value would let "INCLUDEPICTURE \d path" through.
    /// </param>
    /// <param name="IsThreat">The link rule for the target.</param>
    /// <param name="TargetSwitches">Switches whose value is a target as well.</param>
    /// <param name="MayBeComputed">True when a target that begins with a nested field is acceptable.</param>
    private sealed record Rule(int Arguments, string ValueSwitches, Func<string, bool> IsThreat, string TargetSwitches = "", bool MayBeComputed = false);

    // Pasted web content is full of remote pictures, and e-mail leaves "cid:" ones: only network files are refused.
    private static readonly Rule Picture = new(1, "c", LinkRules.IsNetworkFile);

    // Brings in a whole document, so a web address is refused too. A local path is how Word itself writes linked
    // files. The value of \t is a stylesheet, which is fetched and run.
    private static readonly Rule Document = new(1, "cntx", LinkRules.IsRemote, TargetSwitches: "t");

    private static readonly Dictionary<string, Rule> LinkFields = new(StringComparer.OrdinalIgnoreCase)
    {
        // Followed only on a click, so the rule is the one for ordinary hyperlinks.
        ["HYPERLINK"] = new(1, "lot", static target => LinkRules.Classify(target) != LinkThreat.None, MayBeComputed: true),
        ["INCLUDEPICTURE"] = Picture,
        ["IMPORT"] = Picture,
        ["INCLUDETEXT"] = Document,
        ["INCLUDE"] = Document,
        ["RD"] = new(1, "", LinkRules.IsRemote),
        ["LINK"] = new(2, "f", LinkRules.IsRemote), // LINK progId "file" "place in file"
    };

    /// <summary>
    /// True for what separates words in an instruction. Word takes tabs, line and paragraph marks and the ideographic
    /// space for a space, so a list of only the usual ones would read "DDEAUTO⇥cmd" as an unknown field.
    /// </summary>
    internal static bool IsBlank(char c) => c != NestedFieldMarker && (char.IsWhiteSpace(c) || char.IsControl(c));

    /// <summary>True for what Word skips in front of the field name.</summary>
    internal static bool IsPadding(char c) => IsBlank(c) || c == '\'' || IsQuote(c);

    private static bool IsQuote(char c) => Quotes.Contains(c);

    /// <param name="instruction">The text between the field marks.</param>
    /// <param name="isCutOff">
    /// True when there is more text than was read. A field whose target was not reached is then refused.
    /// </param>
    /// <returns>A threat message or null.</returns>
    public static string? FindThreat(string? instruction, bool isCutOff = false)
    {
        var text = instruction.AsSpan();
        while (!text.IsEmpty && IsPadding(text[0]))
            text = text[1..];
        if (text.IsEmpty)
            return isCutOff ? CutOffMessage : null;
        if (text[0] == NestedFieldMarker)
            return DynamicTypeMessage;

        // The name ends where the letters end. Word field names are not case-sensitive.
        int end = 0;
        while (end < text.Length && (char.IsLetterOrDigit(text[end]) || text[end] == '_'))
            end++;
        var type = text[..end].ToString();
        if (type.Equals("DDE", StringComparison.OrdinalIgnoreCase) || type.Equals("DDEAUTO", StringComparison.OrdinalIgnoreCase))
            return DdeMessage;
        if (type.Equals("DATABASE", StringComparison.OrdinalIgnoreCase))
            return DatabaseMessage;
        return LinkFields.TryGetValue(type, out var rule) ? TargetThreat(text[end..], rule, isCutOff) : null;
    }

    private static string? TargetThreat(ReadOnlySpan<char> text, Rule rule, bool isCutOff)
    {
        int argumentsLeft = rule.Arguments;
        char valueOf = '\0'; // the switch whose value comes next
        while (true)
        {
            while (!text.IsEmpty && IsBlank(text[0]))
                text = text[1..];
            if (text.IsEmpty)
                return isCutOff && (argumentsLeft > 0 || IsTargetSwitch(rule, valueOf)) ? CutOffMessage : null;

            // A switch is one backslash and a letter or symbol; "\\\\host" is a path.
            if (text[0] == '\\' && !text.StartsWith(@"\\"))
            {
                char name = text.Length > 1 ? char.ToLowerInvariant(text[1]) : '\0';
                text = text[Math.Min(2, text.Length)..];
                valueOf = name == '*' || rule.ValueSwitches.Contains(name) ? name : '\0';
                continue;
            }

            var token = ReadToken(ref text);
            if (token.Length == 0)
                continue; // an empty "" does not use up the argument that holds the target

            // No part of a link field has a use for a network file, whatever Word takes that part for.
            if (LinkRules.IsNetworkFile(token))
                return TargetMessage;

            if (valueOf != '\0')
            {
                if (IsTargetSwitch(rule, valueOf) && rule.IsThreat(token))
                    return TargetMessage;
                valueOf = '\0';
            }
            else if (argumentsLeft > 0)
            {
                argumentsLeft--;
                if (rule.IsThreat(token))
                    return TargetMessage;
                // Only the beginning decides what a target opens; a nested field further on cannot change that.
                if (!rule.MayBeComputed && token.TrimStart().StartsWith(NestedFieldMarker))
                    return DynamicTargetMessage;
            }
        }
    }

    private static bool IsTargetSwitch(Rule rule, char name) => name != '\0' && rule.TargetSwitches.Contains(name);

    /// <summary>Reads one word or quoted text, without its quotes and with doubled backslashes undone.</summary>
    private static string ReadToken(ref ReadOnlySpan<char> text)
    {
        bool quoted = IsQuote(text[0]);
        int i = quoted ? 1 : 0;
        var token = new StringBuilder();
        for (; i < text.Length; i++)
        {
            char c = text[i];
            if (IsQuote(c) || (!quoted && IsBlank(c)))
                break;
            if (c == '\\' && i + 1 < text.Length && (text[i + 1] == '\\' || IsQuote(text[i + 1])))
                i++;
            token.Append(text[i]);
        }
        text = text[Math.Min(quoted ? i + 1 : i, text.Length)..];
        return token.ToString();
    }
}
