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
}
