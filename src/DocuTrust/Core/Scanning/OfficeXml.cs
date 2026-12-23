using System.Xml;

namespace DocuTrust.Core.Scanning;

/// <summary>Names and attribute rules of the XML in Office packages, in the transitional and the strict form.</summary>
internal static class OfficeXml
{
    public static bool IsWord(string xmlNamespace)
        => xmlNamespace is "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            or "http://purl.oclc.org/ooxml/wordprocessingml/main";

    public static bool IsMath(string xmlNamespace)
        => xmlNamespace is "http://schemas.openxmlformats.org/officeDocument/2006/math"
            or "http://purl.oclc.org/ooxml/officeDocument/math";

    /// <summary>
    /// Reads the attribute that Office reads. Another one with the same local name, such as <c>zz:instr="PAGE"</c> in
    /// front of <c>w:instr="DDEAUTO …"</c>, is a decoy.
    /// </summary>
    public static string? GetAttribute(XmlReader reader, string localName)
    {
        if (!reader.HasAttributes)
            return null;

        // Word's attributes carry its namespace; the other formats use plain names.
        var value = IsWord(reader.NamespaceURI)
            ? reader.GetAttribute(localName, reader.NamespaceURI) ?? reader.GetAttribute(localName)
            : reader.GetAttribute(localName);
        return value ?? FindByLocalName(reader, localName);
    }

    /// <summary>True for an xsd:boolean or a number that is not zero; unknown spellings count as on.</summary>
    public static bool IsOn(string? value) => value?.Trim() is { } text && text is not ("" or "0" or "false" or "off");

    private static string? FindByLocalName(XmlReader reader, string localName)
    {
        string? value = null;
        while (value == null && reader.MoveToNextAttribute())
            if (reader.LocalName == localName)
                value = reader.Value;
        reader.MoveToElement();
        return value;
    }
}
