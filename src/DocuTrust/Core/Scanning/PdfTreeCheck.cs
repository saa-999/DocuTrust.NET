using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Tokens;

namespace DocuTrust.Core.Scanning;

/// <summary>
/// Walks the page tree and the tree of named destinations without recursion. In a proper tree every branch has one
/// parent; a branch that is reached twice means a loop, or a file built to expand to an enormous tree.
/// </summary>
internal static class PdfTreeCheck
{
    /// <summary>Real trees are a handful of levels deep. PdfPig expands them by recursion, one level per call.</summary>
    internal const int MaxDepth = 1_000;

    private const string LimitMessage = "PDF object graph exceeds the inspection limits.";

    public static string? FindProblem(DictionaryToken catalog, PdfObjectResolver resolver, int maxNodes, CancellationToken token)
    {
        if (catalog.TryGet(NameToken.Pages, out IToken? pages) && Walk(pages, resolver, maxNodes, token) is { } pageProblem)
            return pageProblem;

        return catalog.TryGet(NameToken.Names, out IToken? names)
            && resolver.ResolveDictionary(names) is { } nameTrees
            && nameTrees.TryGet(NameToken.Dests, out IToken? destinations)
            ? Walk(destinations, resolver, maxNodes, token)
            : null;
    }

    private static string? Walk(IToken root, PdfObjectResolver resolver, int maxNodes, CancellationToken token)
    {
        var branches = new HashSet<IndirectReference>();
        var pending = new Stack<(IToken Node, int Depth)>();
        pending.Push((root, 0));

        for (int nodes = 1; pending.Count > 0; nodes++)
        {
            if ((nodes & 0x3FF) == 0)
                token.ThrowIfCancellationRequested();
            if (nodes > maxNodes)
                return LimitMessage;

            var (node, depth) = pending.Pop();
            if (resolver.ResolveDictionary(node) is not { } dictionary
                || !dictionary.TryGet(PdfPreflight.HiddenKids, out IToken? kidsToken)
                || resolver.Resolve(kidsToken) is not ArrayToken kids)
                continue; // a leaf; the same page may appear twice

            if (depth > MaxDepth)
                return "The page or name tree of the PDF is too deep.";
            if (node is IndirectReferenceToken reference && !branches.Add(reference.Data))
                return "The page or name tree of the PDF contains a loop.";

            if (kids.Length > maxNodes - nodes - pending.Count)
                return LimitMessage;
            foreach (var kid in kids.Data)
                pending.Push((kid, depth + 1));
        }
        return null;
    }
}
