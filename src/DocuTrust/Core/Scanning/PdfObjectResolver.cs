using UglyToad.PdfPig;
using UglyToad.PdfPig.Tokens;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Turns a token into the value a PDF reader would use: any value may be written as a reference to another object
/// (ISO 32000-1 §7.3.10), so a rule that looks only at values written in place can be avoided by moving them.
/// </summary>
internal sealed class PdfObjectResolver
{
    // Real files use one hop. A reference to a reference is legal; a long or circular chain is not worth following.
    private const int MaxHops = 8;

    private readonly PdfDocument _pdf;

    public PdfObjectResolver(PdfDocument pdf)
    {
        _pdf = pdf;
    }

    /// <summary>
    /// Follows references until it reaches a value. Returns null for a missing object, which the specification
    /// defines as the null object. Any other failure to read an object propagates, so the scan fails closed. So does an
    /// object that holds a word instead of a value, because other programs may find a value behind it.
    /// </summary>
    public IToken? Resolve(IToken? token)
    {
        for (int hop = 0; token is IndirectReferenceToken reference; hop++)
        {
            if (hop == MaxHops)
                throw new ScanLimitExceededException("PDF object references form a loop or an overly long chain.");
            try
            {
                token = _pdf.Structure.GetObject(reference.Data)?.Data;
                if (token is NameToken name && PdfPreflight.TryReadHiddenReference(name, out var hidden))
                    token = new IndirectReferenceToken(hidden);
            }
            catch (InvalidOperationException ex) when (ex.Message.StartsWith("Could not find the object", StringComparison.Ordinal))
            {
                return null;
            }
        }
        if (token is OperatorToken)
            throw new InvalidDataException("A PDF object holds something that is not a value.");
        return token is NullToken ? null : token;
    }

    /// <summary>The dictionary a token stands for (a stream stands for its dictionary), or null.</summary>
    public DictionaryToken? ResolveDictionary(IToken? token) => Resolve(token) switch
    {
        DictionaryToken dictionary => dictionary,
        // The declared /Length is attacker-controlled, so "large" streams are inspected like any other.
        StreamToken stream => stream.StreamDictionary,
        _ => null,
    };
}
