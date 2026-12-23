using System.Text;
using DocuTrust.Core.Scanning;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>Uploads arrive in pieces of any size, so the raw scan must not depend on where a file is cut.</summary>
public class PdfRawScannerChunkTests
{
    // Pieces of PDF syntax that move the scanner between its states, plus near misses of each keyword.
    private static readonly string[] Pieces =
    [
        "1 0 obj", "obj", "endobj", "object", "<<", ">>", "<", ">", "stream\n", "stream", "endstream", "endstrea", "(", ")", "\\",
        "%", "\n", " ", "/", "/JS ", "/J#53 ", "/J#", "/EF", "/F ", "(x)", "9 0 R", "PK\u0003\u0004", "PK", "a", "[", "]", "<41>",
    ];

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void RandomSyntax_GivesTheSameVerdictHoweverItIsSplit(int seed)
    {
        var random = new Random(seed);
        var inputs = Enumerable.Range(0, 20_000).Select(_ => RandomSyntax(random)).ToArray();

        var whole = inputs.Select(input => Scan([input]));
        var split = inputs.Select(input => Scan(input.Chunk(random.Next(1, 24))));

        Assert.Equal(whole, split);
    }

    [Fact]
    public void LongStreamBody_IsLeftAtItsEndMarkerWhereverThatFalls()
    {
        // Body lengths around every size the search doubles to, up to 1,024 bytes.
        var verdicts = Enumerable.Range(0, 1_100)
            .Select(length => Encoding.Latin1.GetBytes($"<<>>stream\n{new string('x', length)}\nendstream /JS "))
            .Select(input => Scan([input]));

        Assert.All(verdicts, verdict => Assert.NotNull(verdict));
    }

    private static byte[] RandomSyntax(Random random)
        => Encoding.Latin1.GetBytes(string.Concat(Enumerable.Range(0, random.Next(1, 30)).Select(_ => Pieces[random.Next(Pieces.Length)])));

    private static string? Scan(IEnumerable<byte[]> chunks)
    {
        var scanner = new PdfRawScanner();
        foreach (var chunk in chunks)
            scanner.Feed(chunk);
        scanner.Complete();
        return scanner.Threat;
    }
}
