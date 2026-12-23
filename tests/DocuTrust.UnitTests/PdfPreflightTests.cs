using System.Text;
using DocuTrust.Core.Scanning;
using UglyToad.PdfPig.Tokens;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>DT-062: finds what would make PdfPig recurse without end, before PdfPig sees the file.</summary>
public class PdfPreflightTests
{
    private const int MaxObjects = 1_000;
    private const string NameTree = "1 0 obj << /Kids [2 0 R] /Limits [(a) (b)] >> endobj";

    private static PdfPreflight Check(string file, int windowSize = int.MaxValue)
    {
        var bytes = Encoding.Latin1.GetBytes(file);
        var preflight = new PdfPreflight(MaxObjects);
        for (int offset = 0; offset < bytes.Length; offset += Math.Min(windowSize, bytes.Length - offset))
            preflight.Feed(bytes.AsSpan(offset, Math.Min(windowSize, bytes.Length - offset)), offset);
        preflight.Complete(new MemoryStream(bytes), CancellationToken.None);
        return preflight;
    }

    private static string Apply(string file, IEnumerable<BytePatch> patches)
    {
        var bytes = Encoding.Latin1.GetBytes(file);
        foreach (var patch in patches)
            bytes[patch.Position] = patch.Value;
        return Encoding.Latin1.GetString(bytes);
    }

    [Theory]
    [InlineData("<< /Kids [2 0 R] >>", "<< /Kid\u0001 [2 0 R] >>")]
    [InlineData("<</Type/Kids/Kids[2 0 R]>>", "<</Type/Kid\u0001/Kid\u0001[2 0 R]>>")]
    [InlineData("<< /#4bids 1 /Kid#73 2 >>", "<< /#4bid\u0001 1 /Kid#01 2 >>")]
    [InlineData("<< /#4#Bids 1 >>", "<< /#4#Bid\u0001 1 >>")] // PdfPig ignores the extra "#"
    public void Kids_IsHiddenWithoutMovingAnything(string file, string expected)
    {
        var preflight = Check(file);

        Assert.Equal(expected, Apply(file, preflight.KidsPatches));
    }

    [Theory]
    [InlineData("<< /kids 1 /Kid 2 /KKids 3 /Ki#ds 4 /Kid#7 5 /K ids 6 (Kids) >>")]
    [InlineData("<< /First 7 0 R /Last 8 0 R >>")]
    public void OtherNames_AreLeftAlone(string file)
    {
        var preflight = Check(file);

        Assert.Empty(preflight.KidsPatches);
        Assert.Null(preflight.Problem);
    }

    [Theory]
    [InlineData("4 0 obj 5 0 R endobj", "4 0 obj /5~0  endobj")]
    [InlineData("4 0 obj\r\n12\n3\tR\nendobj", "4 0 obj\r\n/12~3 \nendobj")]
    [InlineData("4 0 obj 5   0   R/A", "4 0 obj /5~0     /A")]
    public void ObjectThatIsOnlyAReference_IsShownAsAName(string file, string expected)
    {
        var preflight = Check(file);

        Assert.Equal(expected, Apply(file, preflight.ReferencePatches));
    }

    [Theory]
    [InlineData("4 0 obj 12 endobj")]
    [InlineData("4 0 obj -1.5 endobj")]
    [InlineData("4 0 obj [5 0 R] endobj")]
    [InlineData("4 0 obj << /A 5 0 R >> endobj")]
    [InlineData("4 0 obj <0A0B> endobj 5 0 R")]
    [InlineData("4 0 obj true endobj 5 0 R")]
    public void OrdinaryObject_IsLeftAlone(string file)
    {
        var preflight = Check(file);

        Assert.Empty(preflight.ReferencePatches);
        Assert.Null(preflight.Problem);
    }

    [Theory]
    [InlineData("4 0 obj 5 % comment\n 0 R endobj")]
    [InlineData("4 0 obj +5 0 R endobj")]
    [InlineData("4 0 obj 5.0 0 R endobj")]
    [InlineData("4 0 obj % comment\n5 0 R endobj")]
    public void ReferenceWrittenInAnUnusualWay_IsAProblem(string file)
    {
        var preflight = Check(file);

        Assert.Contains("malformed", preflight.Problem);
    }

    [Theory]
    [InlineData("4 0 obj %\n[5 -1 R] endobj")] // PdfPig throws ArgumentOutOfRangeException
    [InlineData("4 0 obj %\n<< (a) 1 >> endobj")]
    public void ObjectThatPdfPigCannotRead_IsLeftToPdfPig(string file)
    {
        var preflight = Check(file);

        Assert.Null(preflight.Problem);
    }

    [Fact]
    public void HiddenReference_CanBeReadBack()
    {
        bool found = PdfPreflight.TryReadHiddenReference(NameToken.Create("12~3"), out var reference);

        Assert.True(found);
        Assert.Equal((12, 3), (reference.ObjectNumber, reference.Generation));
    }

    [Theory]
    [InlineData("Launch")]
    [InlineData("~3")]
    [InlineData("12~")]
    [InlineData("12~x")]
    public void OrdinaryName_IsNotReadAsAReference(string name)
    {
        bool found = PdfPreflight.TryReadHiddenReference(NameToken.Create(name), out _);

        Assert.False(found);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(7)]
    public void WindowBorders_DoNotMatter(int windowSize)
    {
        const string File = NameTree + " 4 0 obj 5 0 R endobj 6 0 obj<</Kid#73[7 0 R]>>endobj";

        var whole = Check(File);

        var preflight = Check(File, windowSize);

        Assert.Equal(whole.KidsPatches, preflight.KidsPatches);
        Assert.Equal(whole.ReferencePatches, preflight.ReferencePatches);
    }

    [Theory]
    [InlineData("4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length 9 >> stream\n")]
    [InlineData("4 0 obj<</First 4/N 1/Filter[/ASCIIHexDecode/FlateDecode]/DecodeParms[null<</Columns 4>>]>>stream\r\n")]
    [InlineData("4 0 obj << /First 4 /N 1 >> endobj")] // no stream at all
    public void ObjectStreamWithAFilter_IsLeftToTheDecodeLimiter(string file)
    {
        var preflight = Check(file);

        Assert.Null(preflight.Problem);
        Assert.Empty(preflight.PlainObjectStreams);
    }

    [Theory]
    [InlineData("4 0 obj << /Type /ObjStm /N 1 /First 4 >>\nstream\n")]
    [InlineData("4 0 obj<</First 4/N 1>>stream\r\n")]
    public void ObjectStreamWithoutAFilter_IsRecordedWhereItsDataStarts(string file)
    {
        var preflight = Check(file + "5 0 << >>");

        Assert.Null(preflight.Problem);
        Assert.Equal(file.Length, Assert.Single(preflight.PlainObjectStreams));
    }

    [Theory]
    [InlineData("4 0 obj << /N 1 /F#69rst 4 >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First %\n4 >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First 4 /X (a) >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First 4 /Filter [] >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First 4 /Filter 9 0 R >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First 4 /Filter /FlateDecode /Filter null >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First 4 /F /FlateDecode >> stream\n")]
    [InlineData("4 0 obj << /N 1 /First 4 >> stream \n")]
    [InlineData("4 0 obj << /N 1 /First 4 >> stream\r")]
    [InlineData("4 0 obj << /A 1 >> << /N 1 /First 4 >> stream\n")]
    [InlineData("4 0 obj << /N 1.2.3 /First 4 >> stream\n")]
    [InlineData("% 4 0 obj << /N 1 /First 4 /Filter /FlateDecode >> stream\n")]
    [InlineData("<< /N 1 /First 4 /Filter /FlateDecode >> stream\n")]
    public void ObjectStreamDescribedInAnUnusualWay_IsAProblem(string file)
    {
        var preflight = Check(file);

        Assert.Contains("unusual way", preflight.Problem);
    }

    [Fact]
    public void UncompressedObjectStreamOfAnEncryptedFile_IsAProblem()
    {
        var preflight = Check("4 0 obj << /N 1 /First 4 >> stream\n trailer << /Encrypt 9 0 R >>");

        Assert.Contains("encrypted", preflight.Problem);
    }

    [Theory]
    [InlineData("1001")]
    [InlineData("+1001")]
    [InlineData("99999999999999999999999")]
    [InlineData("1 /N 1001")]
    public void ObjectStreamWithTooManyObjects_IsAProblem(string count)
    {
        var preflight = Check($"4 0 obj << /N {count} /First 4 /Filter /FlateDecode >> stream\n");

        Assert.Contains("inspection limits", preflight.Problem);
    }

    [Theory]
    [InlineData("<< /Kid\u0001 [2 0 R] >>")]
    [InlineData("<< /Kid#01 [2 0 R] >>")]
    public void NameThatStandsForAHiddenOne_IsAProblem(string file)
    {
        var preflight = Check(file);

        Assert.Contains("reserved", preflight.Problem);
    }

    [Theory]
    [InlineData("/Kids", 1_000_001)]
    [InlineData("obj%", 200_001)]
    [InlineData("obj%", 50_000)] // comments that never end: reading each of them to the end would take hours
    public void FileMadeOfTraps_IsAProblem(string trap, int count)
    {
        var preflight = Check(string.Concat(Enumerable.Repeat(trap, count)));

        Assert.Contains("inspection limits", preflight.Problem);
    }

    [Fact]
    public void HideKids_ChangesDecodedObjects()
    {
        var objects = "1 0 << /Kids [2 0 R] /Kid#73 3 >>"u8.ToArray();

        bool hidden = PdfPreflight.HideKids(objects);

        Assert.True(hidden);
        Assert.Equal("1 0 << /Kid\u0001 [2 0 R] /Kid#01 3 >>", Encoding.Latin1.GetString(objects));
    }

    [Fact]
    public void HideKids_ReservedName_IsReported()
    {
        bool hidden = PdfPreflight.HideKids("<< /Kid\u0001 1 >>"u8.ToArray());

        Assert.False(hidden);
    }
}
