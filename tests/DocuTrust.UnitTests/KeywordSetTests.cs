using System.Text;
using DocuTrust.Core.Scanning;
using DocuTrust.Tests.TestSupport;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>The keyword automaton must find exactly what a plain search finds, however the input is split.</summary>
public class KeywordSetTests
{
    // Overlapping prefixes, suffixes and repeats: the shapes that break a wrong failure link.
    private static readonly string[] Tricky = ["ab", "aba", "bab", "aabb", "cab", "abcabd", "c"];

    [Theory]
    [InlineData("xxSHELLxx")]
    [InlineData("shell")]
    [InlineData("sshell")]
    public void Keyword_InAnyCase_IsFound(string text)
    {
        Assert.Equal("Shell", new KeywordSet(["Shell"]).FindFirst(TestFiles.Ascii(text)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void Utf16Keyword_AtEitherAlignment_IsFound(int leadingBytes)
    {
        byte[] data = [.. new byte[leadingBytes], .. TestFiles.Utf16("AUTOopen")];

        Assert.Equal("AutoOpen", new KeywordSet(["AutoOpen"]).FindFirst(data));
    }

    [Theory]
    [InlineData("")]
    [InlineData("She ll")]
    [InlineData("Shel")]
    public void TextWithoutKeyword_IsNotMatched(string text)
    {
        Assert.Null(new KeywordSet(["Shell", "AutoOpen"]).FindFirst(TestFiles.Ascii(text)));
    }

    [Fact]
    public void KeywordsEndingTogether_ReportTheLongest()
    {
        Assert.Equal("WScript.Shell", new KeywordSet(["Shell", "WScript.Shell"]).FindFirst("new wscript.shell"u8));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void RandomInput_GivesTheSameResultAsPlainSearch(int seed)
    {
        var random = new Random(seed);
        var set = new KeywordSet(Tricky);
        var inputs = Enumerable.Range(0, 5_000).Select(_ => RandomText(random)).ToArray();

        var expected = inputs.Select(PlainSearch);
        var actual = inputs.Select(input => set.FindFirst(input));

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(6)]
    public void InputSplitAnywhere_GivesTheSameResultAsOnePiece(int seed)
    {
        var random = new Random(seed);
        var set = new KeywordSet(Tricky);
        var inputs = Enumerable.Range(0, 5_000).Select(_ => RandomText(random)).ToArray();

        var whole = inputs.Select(input => set.FindFirst(input));
        var split = inputs.Select(input => FindInTwoPieces(set, input, random.Next(input.Length + 1)));

        Assert.Equal(whole, split);
    }

    [Fact]
    public void EmptySet_IsRefused() => Assert.Throws<ArgumentException>(() => new KeywordSet([]));

    [Theory]
    [InlineData("")]
    [InlineData("ماكرو")]
    public void KeywordThatIsNotPlainAscii_IsRefused(string keyword)
        => Assert.Throws<ArgumentException>(() => new KeywordSet([keyword]));

    private static byte[] RandomText(Random random)
    {
        // Three letters and NUL: matches are common, and UTF-16 forms appear by chance as well.
        var bytes = new byte[random.Next(1, 14)];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = "abcC\0"u8[random.Next(5)];
        return bytes;
    }

    /// <summary>The definition, spelled out: the match that ends first, and the longest of those.</summary>
    private static string? PlainSearch(byte[] data)
    {
        var text = Encoding.Latin1.GetString(data).ToLowerInvariant();
        return Tricky
            .SelectMany(k => new[] { (Keyword: k, Bytes: k), (Keyword: k, Bytes: string.Concat(k.Select(c => $"{c}\0"))) })
            .Select(p => (p.Keyword, p.Bytes.Length, Start: text.IndexOf(p.Bytes, StringComparison.Ordinal)))
            .Where(m => m.Start >= 0)
            .OrderBy(m => m.Start + m.Length).ThenByDescending(m => m.Length)
            .Select(m => m.Keyword)
            .FirstOrDefault();
    }

    private static string? FindInTwoPieces(KeywordSet set, byte[] data, int cut)
    {
        int state = 0;
        return set.FindFirst(data.AsSpan(0, cut), ref state) ?? set.FindFirst(data.AsSpan(cut), ref state);
    }
}
