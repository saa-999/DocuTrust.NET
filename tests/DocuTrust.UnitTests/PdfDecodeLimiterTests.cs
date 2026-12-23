using System.Text;
using DocuTrust.Core.Scanning;
using DocuTrust.Tests.TestSupport;
using UglyToad.PdfPig.Filters;
using UglyToad.PdfPig.Tokens;
using Xunit;

namespace DocuTrust.Tests;

/// <summary>Regression tests for DT-043: the limiter's size estimates must never be below what PdfPig decodes.</summary>
public class PdfDecodeLimiterTests
{
    private static DictionaryToken Dictionary(string filter)
        => new(new Dictionary<NameToken, IToken> { [NameToken.Filter] = NameToken.Create(filter) });

    private static IFilter LimitedFilter(string filter, PdfScanLimits limits, out PdfDecodeLimiter limiter)
    {
        limiter = new PdfDecodeLimiter(limits);
        return Assert.Single(limiter.GetFilters(Dictionary(filter)));
    }

    public static TheoryData<string> Inputs => new()
    {
        "",
        "a",
        "TOBEORNOTTOBEORTOBEORNOT",
        new string('x', 20_000),
        string.Concat(Enumerable.Range(0, 3000).Select(i => (i * 7919 % 1000).ToString())),
    };

    [Theory]
    [MemberData(nameof(Inputs))]
    public void Lzw_EstimateCoversActualOutput(string text)
    {
        var data = Encoding.ASCII.GetBytes(text);
        var encoded = LzwEncoder.Encode(data);

        // A limit exactly at the real size must pass; one byte below must be refused.
        var filter = LimitedFilter("LZWDecode", new PdfScanLimits { MaxStreamBytes = data.Length, CompressionRatioThresholdBytes = long.MaxValue }, out _);
        var decoded = filter.Decode(encoded, Dictionary("LZWDecode"), DefaultFilterProvider.Instance, 0);
        Assert.Equal(data, decoded.ToArray());

        if (data.Length > 0)
        {
            var tight = LimitedFilter("LZWDecode", new PdfScanLimits { MaxStreamBytes = data.Length - 1 }, out var limiter);
            Assert.Throws<ScanLimitExceededException>(() => tight.Decode(encoded, Dictionary("LZWDecode"), DefaultFilterProvider.Instance, 0));
            Assert.NotNull(limiter.Violation);
        }
    }

    [Fact]
    public void Lzw_Bomb_RefusedBeforeDecoding()
    {
        var encoded = LzwEncoder.Encode(new byte[16 * 1024 * 1024]);
        var filter = LimitedFilter("LZWDecode", new PdfScanLimits { MaxStreamBytes = 1024 * 1024 }, out var limiter);

        Assert.Throws<ScanLimitExceededException>(() => filter.Decode(encoded, Dictionary("LZWDecode"), DefaultFilterProvider.Instance, 0));
        Assert.Contains("decompress", limiter.Violation);
    }

    [Fact]
    public void Flate_ExactLimit_Passes_AndOneByteLess_IsRefused()
    {
        var data = Encoding.ASCII.GetBytes(new string('q', 5000));
        var encoded = PdfFixtures.Flate(data);
        var limits = new PdfScanLimits { MaxStreamBytes = data.Length, CompressionRatioThresholdBytes = long.MaxValue };

        var decoded = LimitedFilter("FlateDecode", limits, out _).Decode(encoded, Dictionary("FlateDecode"), DefaultFilterProvider.Instance, 0);
        Assert.Equal(data, decoded.ToArray());

        var strict = LimitedFilter("FlateDecode", new PdfScanLimits { MaxStreamBytes = data.Length - 1 }, out _);
        Assert.Throws<ScanLimitExceededException>(() => strict.Decode(encoded, Dictionary("FlateDecode"), DefaultFilterProvider.Instance, 0));
    }

    [Fact]
    public void BitmapCodecs_AreRefused()
    {
        var filter = LimitedFilter("CCITTFaxDecode", PdfScanLimits.Default, out var limiter);

        Assert.Throws<ScanLimitExceededException>(() => filter.Decode(new byte[16], Dictionary("CCITTFaxDecode"), DefaultFilterProvider.Instance, 0));
        Assert.NotNull(limiter.Violation);
    }

    [Fact]
    public void AfterViolation_EveryLaterDecodeIsRefused()
    {
        var limiter = new PdfDecodeLimiter(new PdfScanLimits { MaxStreamBytes = 10 });
        var flate = Assert.Single(limiter.GetFilters(Dictionary("FlateDecode")));
        var big = PdfFixtures.Flate(new byte[100]);
        var small = PdfFixtures.Flate(new byte[1]);

        Assert.Throws<ScanLimitExceededException>(() => flate.Decode(big, Dictionary("FlateDecode"), DefaultFilterProvider.Instance, 0));
        Assert.Throws<ScanLimitExceededException>(() => flate.Decode(small, Dictionary("FlateDecode"), DefaultFilterProvider.Instance, 0));
    }

    // ----- DT-062 and DT-063: cross-reference streams and hidden trees -----

    private static DictionaryToken CrossReferences(double[] widths, double size, params double[] index)
    {
        var entries = new Dictionary<NameToken, IToken>
        {
            [NameToken.W] = Numbers(widths),
            [NameToken.Size] = new NumericToken(size),
        };
        if (index.Length > 0)
            entries[NameToken.Index] = Numbers(index);
        return new DictionaryToken(entries);
    }

    private static ArrayToken Numbers(double[] values) => new(values.Select(v => (IToken)new NumericToken(v)).ToArray());

    [Theory]
    [InlineData(-1)]
    [InlineData(-0.5)]
    [InlineData(9)]
    [InlineData(2147483647)]
    public void FieldWidthThatNoFileHas_IsRefused(double width)
    {
        var limiter = new PdfDecodeLimiter(PdfScanLimits.Default);

        Assert.Throws<ScanLimitExceededException>(() => limiter.GetFilters(CrossReferences([1, width, 2], size: 10)));
        Assert.Contains("field widths", limiter.Violation);
    }

    [Theory]
    [InlineData(5_000_001, new double[0])]
    [InlineData(10, new double[] { 0, 5_000_001 })]
    [InlineData(10, new double[] { 0, 3_000_000, 9, 3_000_000 })]
    public void MoreDeclaredObjectsThanAnyFileHas_AreRefused(double size, double[] index)
    {
        var limiter = new PdfDecodeLimiter(PdfScanLimits.Default);

        Assert.Throws<ScanLimitExceededException>(() => limiter.GetFilters(CrossReferences([1, 4, 2], size, index)));
        Assert.Contains("too many objects", limiter.Violation);
    }

    [Fact]
    public void DeclaredObjects_AreCountedAcrossTheDocument()
    {
        var limiter = new PdfDecodeLimiter(PdfScanLimits.Default);
        limiter.GetFilters(CrossReferences([1, 4, 2], size: 4_000_000));

        Assert.Throws<ScanLimitExceededException>(() => limiter.GetFilters(CrossReferences([1, 4, 2], size: 4_000_000)));
    }

    [Theory]
    [InlineData(true, "<< /Kid\u0001 [2 0 R] >>")]
    [InlineData(false, "<< /Kids [2 0 R] >>")]
    public void Kids_AreHiddenInDecodedObjectsOnlyOnRequest(bool hideTrees, string expected)
    {
        var limiter = new PdfDecodeLimiter(PdfScanLimits.Default, hideTrees);
        var filter = Assert.Single(limiter.GetNamedFilters([NameToken.FlateDecode]));

        var decoded = filter.Decode(PdfFixtures.Flate("<< /Kids [2 0 R] >>"u8.ToArray()), Dictionary("FlateDecode"), DefaultFilterProvider.Instance, 0);

        Assert.Equal(expected, Encoding.Latin1.GetString(decoded.Span));
    }

    [Fact]
    public void ReservedNameInDecodedObjects_IsRefused()
    {
        var limiter = new PdfDecodeLimiter(PdfScanLimits.Default, hideTrees: true);
        var filter = Assert.Single(limiter.GetNamedFilters([NameToken.FlateDecode]));
        var encoded = PdfFixtures.Flate("<< /Kid\u0001 1 >>"u8.ToArray());

        Assert.Throws<ScanLimitExceededException>(() => filter.Decode(encoded, Dictionary("FlateDecode"), DefaultFilterProvider.Instance, 0));
        Assert.Contains("reserved", limiter.Violation);
    }
}
