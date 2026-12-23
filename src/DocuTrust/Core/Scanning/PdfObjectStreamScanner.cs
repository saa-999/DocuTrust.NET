using UglyToad.PdfPig;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Filters;
using UglyToad.PdfPig.Tokens;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Runs the name scan of <see cref="PdfRawScanner"/> over the decoded content of every object stream. Objects are
/// either written plainly in the file or packed into object streams, so together the two scans see every object,
/// linked from the catalog or not, in time linear in the decoded size.
/// </summary>
internal static class PdfObjectStreamScanner
{
    // `filters` is the scan's PdfDecodeLimiter, so the decompression budget covers these streams too.
    public static string? FindThreat(PdfDocument pdf, IFilterProvider filters, CancellationToken token)
    {
        // Every revision counts: an earlier one may use object streams that the latest does not.
        var numbers = new HashSet<long>();
        foreach (var part in pdf.Structure.CrossReferenceTable.Parts)
            foreach (var location in part.ObjectOffsets.Values)
                if (location.Type == XrefEntryType.ObjectStream)
                    numbers.Add(location.Value1);

        var resolver = new PdfObjectResolver(pdf);
        foreach (long number in numbers)
        {
            token.ThrowIfCancellationRequested();
            if (resolver.Resolve(new IndirectReferenceToken(new IndirectReference(number, 0))) is not StreamToken stream)
                continue; // missing: none of its objects can be read by anyone

            var scanner = new PdfRawScanner(insideObjectStream: true);
            scanner.Feed(stream.Decode(filters).Span);
            scanner.Complete();
            if (scanner.Threat != null)
                return scanner.Threat;
        }
        return null;
    }
}
