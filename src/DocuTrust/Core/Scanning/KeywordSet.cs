namespace DocuTrust.Core.Scanning;

/// <summary>
/// A case-insensitive set of ASCII keywords searched in raw bytes, both as ASCII and as UTF-16LE.
/// UTF-16LE patterns are matched at every byte offset, so both 2-byte alignments are covered.
/// </summary>
/// <remarks>
/// The keywords are compiled into one Aho-Corasick automaton whose failure links are resolved up front, so a search
/// does exactly one table lookup per byte: O(n) for n bytes, whatever the number of keywords and however the input is
/// crafted. (Trying every keyword at every candidate position is O(n x keywords x length) in the worst case.)
/// Bytes that behave the same share a column, which keeps the table small enough for the CPU cache.
/// The automaton state carries over between calls, so a keyword split across two chunks is found without re-reading
/// the end of the previous chunk. Instances are immutable and safe to share between threads.
/// </remarks>
internal sealed class KeywordSet
{
    private const int Alphabet = 256;

    // Column of each byte value. Upper and lower case share a column; bytes that are in no keyword share column 0.
    private readonly byte[] _columnOf = new byte[Alphabet];

    // Row-major transition table. A state is stored as the index of its row, so no multiplication is needed.
    private readonly ushort[] _next;

    // Rows from this index on are accepting states (they are numbered last), which makes the test one comparison.
    private readonly int _firstAccepting;
    private readonly int _columns;
    private readonly string[] _keywordOfAccepting;

    public KeywordSet(IEnumerable<string> keywords)
    {
        var patterns = new List<(string Keyword, byte[] Bytes)>();
        foreach (var keyword in keywords)
        {
            if (string.IsNullOrEmpty(keyword) || keyword.Any(c => c > 0x7F))
                throw new ArgumentException("Keywords must be non-empty ASCII strings.", nameof(keywords));
            patterns.Add((keyword, Encode(keyword, utf16: false)));
            patterns.Add((keyword, Encode(keyword, utf16: true)));
        }
        if (patterns.Count == 0)
            throw new ArgumentException("At least one keyword is required.", nameof(keywords));

        _columns = AssignColumns(patterns);

        // 1. Trie of all patterns. Row 0 is the root; 0 also means "no child" because nothing leads back to the root.
        var trie = new List<int[]> { new int[_columns] };
        var keywordOf = new List<string?> { null };
        foreach (var (keyword, bytes) in patterns)
        {
            int node = 0;
            foreach (byte b in bytes)
            {
                ref int child = ref trie[node][_columnOf[b]];
                if (child == 0)
                {
                    child = trie.Count;
                    trie.Add(new int[_columns]);
                    keywordOf.Add(null);
                }
                node = child;
            }
            keywordOf[node] ??= keyword;
        }

        // 2. Breadth-first: replace every missing child with the child of the longest proper suffix, which is
        //    shallower and therefore already complete. A node without a keyword inherits its suffix's keyword.
        var suffix = new int[trie.Count];
        var queue = new Queue<int>(trie[0].Where(child => child != 0));
        while (queue.Count > 0)
        {
            int node = queue.Dequeue();
            keywordOf[node] ??= keywordOf[suffix[node]];
            for (int column = 0; column < _columns; column++)
            {
                int viaSuffix = trie[suffix[node]][column];
                if (trie[node][column] == 0)
                {
                    trie[node][column] = viaSuffix;
                }
                else
                {
                    suffix[trie[node][column]] = viaSuffix;
                    queue.Enqueue(trie[node][column]);
                }
            }
        }

        // 3. Flatten, with the accepting states last.
        if ((long)trie.Count * _columns > ushort.MaxValue + 1)
            throw new ArgumentException("Too many keywords for one set.", nameof(keywords));

        var order = Enumerable.Range(0, trie.Count).OrderBy(node => keywordOf[node] != null).ToArray();
        var rowOf = new int[trie.Count];
        for (int i = 0; i < order.Length; i++)
            rowOf[order[i]] = i * _columns;

        _next = new ushort[trie.Count * _columns];
        for (int i = 0; i < order.Length; i++)
            for (int column = 0; column < _columns; column++)
                _next[i * _columns + column] = (ushort)rowOf[trie[order[i]][column]];

        _keywordOfAccepting = order.Select(node => keywordOf[node]).OfType<string>().ToArray();
        _firstAccepting = (trie.Count - _keywordOfAccepting.Length) * _columns;
    }

    /// <summary>
    /// Returns a keyword whose ASCII or UTF-16LE encoding is fully contained in <paramref name="data"/>, or null.
    /// The match that ends first wins; when several end together, the longest one does.
    /// </summary>
    public string? FindFirst(ReadOnlySpan<byte> data)
    {
        int state = 0;
        return FindFirst(data, ref state);
    }

    /// <summary>
    /// Searches the next chunk of a longer input. Start with <paramref name="state"/> = 0 and pass the same variable
    /// for every chunk.
    /// </summary>
    public string? FindFirst(ReadOnlySpan<byte> data, ref int state)
    {
        ushort[] next = _next;
        byte[] columnOf = _columnOf;
        int firstAccepting = _firstAccepting;
        int current = state;
        foreach (byte b in data)
        {
            current = next[current + columnOf[b]];
            if (current >= firstAccepting)
            {
                state = current;
                return _keywordOfAccepting[(current - firstAccepting) / _columns];
            }
        }
        state = current;
        return null;
    }

    /// <summary>Gives every distinct folded byte its own column and returns the number of columns.</summary>
    private int AssignColumns(List<(string Keyword, byte[] Bytes)> patterns)
    {
        int columns = 1; // column 0: bytes that appear in no keyword
        foreach (byte b in patterns.SelectMany(p => p.Bytes))
        {
            if (_columnOf[b] != 0)
                continue;
            _columnOf[b] = (byte)columns++;
            if (b is >= (byte)'a' and <= (byte)'z')
                _columnOf[b & ~0x20] = _columnOf[b];
        }
        return columns;
    }

    private static byte Fold(byte value) => value is >= (byte)'A' and <= (byte)'Z' ? (byte)(value | 0x20) : value;

    private static byte[] Encode(string keyword, bool utf16)
    {
        var bytes = new byte[utf16 ? keyword.Length * 2 : keyword.Length];
        for (int i = 0; i < keyword.Length; i++)
            bytes[utf16 ? i * 2 : i] = Fold((byte)keyword[i]);
        return bytes;
    }
}
