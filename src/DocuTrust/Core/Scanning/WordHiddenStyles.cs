namespace DocuTrust.Core.Scanning;

/// <summary>
/// The styles of one package that hide text, and the styles that cover only a part of some field code. Styles are kept
/// in a part of their own, which may come after the text, so both are collected first and compared at the end.
/// </summary>
internal sealed class WordHiddenStyles
{
    private readonly HashSet<string> _hidden = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _basedOn = new(StringComparer.OrdinalIgnoreCase); // base → styles
    private readonly HashSet<string> _suspects = new(StringComparer.OrdinalIgnoreCase);
    private string? _current;

    /// <summary>Starts the definition of a style; the next two methods refer to it.</summary>
    public void Begin(string? styleId) => _current = styleId;

    public void End() => _current = null;

    public void HideCurrent()
    {
        if (_current != null)
            _hidden.Add(_current);
    }

    public void BaseCurrentOn(string? baseId)
    {
        if (_current == null || baseId == null)
            return;
        if (!_basedOn.TryGetValue(baseId, out var styles))
            _basedOn.Add(baseId, styles = []);
        styles.Add(_current);
    }

    public void UsedInPartOfACode(string? styleId)
    {
        if (styleId != null)
            _suspects.Add(styleId);
    }

    /// <summary>Call this after every part of the package has been read. Returns a threat message or null.</summary>
    public string? FindThreat()
    {
        if (_suspects.Count == 0)
            return null;

        // A style hides text when any style it is based on does. Each style enters the queue once, so loops end.
        var pending = new Queue<string>(_hidden);
        while (pending.TryDequeue(out var style))
        {
            if (_suspects.Contains(style))
                return WordFieldReader.HiddenMessage;
            if (_basedOn.TryGetValue(style, out var derived))
                foreach (var next in derived)
                    if (_hidden.Add(next))
                        pending.Enqueue(next);
        }
        return null;
    }
}
