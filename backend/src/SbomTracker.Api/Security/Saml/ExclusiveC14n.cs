using System.Text;
using System.Xml;

namespace SbomTracker.Api.Security.Saml;

/// <summary>
/// Pure managed, Native-AOT-safe implementation of Exclusive XML Canonicalization 1.0
/// (http://www.w3.org/2001/10/xml-exc-c14n#) with InclusiveNamespaces PrefixList support
/// and optional exclusion of an enveloped ds:Signature element.
/// </summary>
public static class ExclusiveC14n
{
    private const string XmlnsNamespace = "http://www.w3.org/2000/xmlns/";

    public static byte[] Canonicalize(
        XmlElement element,
        IReadOnlySet<string>? inclusivePrefixes = null,
        XmlElement? excludeElement = null)
    {
        var sb = new StringBuilder();
        var ancestorNs = CollectInScopeNamespaces(element);
        var renderedNs = new Dictionary<string, string>(StringComparer.Ordinal);
        WriteElement(element, ancestorNs, renderedNs, inclusivePrefixes ?? new HashSet<string>(StringComparer.Ordinal), excludeElement, sb);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static Dictionary<string, string> CollectInScopeNamespaces(XmlElement element)
    {
        var chain = new Stack<XmlElement>();
        XmlNode? current = element;
        while (current is XmlElement el)
        {
            chain.Push(el);
            current = el.ParentNode;
        }

        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        while (chain.Count > 0)
        {
            var el = chain.Pop();
            if (!string.IsNullOrEmpty(el.NamespaceURI))
                map[el.Prefix] = el.NamespaceURI;
            if (el.HasAttributes)
            {
                foreach (XmlAttribute attr in el.Attributes)
                {
                    if (attr.Name == "xmlns")
                        map[""] = attr.Value;
                    else if (attr.Prefix == "xmlns")
                        map[attr.LocalName] = attr.Value;
                    else if (!string.IsNullOrEmpty(attr.Prefix) && !string.IsNullOrEmpty(attr.NamespaceURI) && attr.Prefix != "xml")
                        map[attr.Prefix] = attr.NamespaceURI;
                }
            }
        }
        return map;
    }

    private static void WriteElement(
        XmlElement element,
        Dictionary<string, string> inScopeNs,
        Dictionary<string, string> renderedNs,
        IReadOnlySet<string> inclusivePrefixes,
        XmlElement? excludeElement,
        StringBuilder sb)
    {
        if (ReferenceEquals(element, excludeElement)) return;

        var localScope = new Dictionary<string, string>(inScopeNs, StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(element.NamespaceURI))
            localScope[element.Prefix] = element.NamespaceURI;
        var regularAttrs = new List<XmlAttribute>();

        if (element.HasAttributes)
        {
            foreach (XmlAttribute attr in element.Attributes)
            {
                if (attr.Name == "xmlns")
                {
                    localScope[""] = attr.Value;
                }
                else if (attr.Prefix == "xmlns")
                {
                    localScope[attr.LocalName] = attr.Value;
                }
                else
                {
                    if (!string.IsNullOrEmpty(attr.Prefix) && !string.IsNullOrEmpty(attr.NamespaceURI) && attr.Prefix != "xml")
                        localScope[attr.Prefix] = attr.NamespaceURI;
                    regularAttrs.Add(attr);
                }
            }
        }

        // Determine visibly utilized prefixes (element + its non-xmlns attributes + inclusive list)
        var utilizedPrefixes = new HashSet<string>(StringComparer.Ordinal) { element.Prefix };
        foreach (var attr in regularAttrs)
        {
            if (!string.IsNullOrEmpty(attr.Prefix) && attr.Prefix != "xml")
                utilizedPrefixes.Add(attr.Prefix);
        }
        foreach (var p in inclusivePrefixes)
        {
            var normalized = p == "#default" ? "" : p;
            if (localScope.ContainsKey(normalized))
                utilizedPrefixes.Add(normalized);
        }

        var nextRendered = new Dictionary<string, string>(renderedNs, StringComparer.Ordinal);
        var nsToEmit = new List<(string Prefix, string Uri)>();

        foreach (var prefix in utilizedPrefixes)
        {
            var hasValue = localScope.TryGetValue(prefix, out var uri);
            if (!hasValue)
            {
                if (prefix == "" && renderedNs.TryGetValue("", out var prevDefault) && prevDefault != "")
                {
                    nsToEmit.Add(("", ""));
                    nextRendered[""] = "";
                }
                continue;
            }

            if (prefix == "" && uri == "" && (!renderedNs.TryGetValue("", out var prevDef) || prevDef == ""))
                continue;

            if (!renderedNs.TryGetValue(prefix, out var renderedUri) || renderedUri != uri)
            {
                nsToEmit.Add((prefix, uri!));
                nextRendered[prefix] = uri!;
            }
        }

        // Sort namespace declarations: default ("") first, then lexicographically by prefix
        nsToEmit.Sort((a, b) => string.CompareOrdinal(a.Prefix, b.Prefix));

        // Sort regular attributes by namespace URI (empty first), then local name
        regularAttrs.Sort((a, b) =>
        {
            var nsCmp = string.CompareOrdinal(a.NamespaceURI, b.NamespaceURI);
            return nsCmp != 0 ? nsCmp : string.CompareOrdinal(a.LocalName, b.LocalName);
        });

        sb.Append('<').Append(element.Name);

        foreach (var (prefix, uri) in nsToEmit)
        {
            sb.Append(prefix == "" ? " xmlns=\"" : $" xmlns:{prefix}=\"");
            AppendEscapedAttribute(sb, uri);
            sb.Append('"');
        }

        foreach (var attr in regularAttrs)
        {
            sb.Append(' ').Append(attr.Name).Append("=\"");
            AppendEscapedAttribute(sb, attr.Value);
            sb.Append('"');
        }

        sb.Append('>');

        foreach (XmlNode child in element.ChildNodes)
        {
            switch (child.NodeType)
            {
                case XmlNodeType.Element:
                    WriteElement((XmlElement)child, localScope, nextRendered, inclusivePrefixes, excludeElement, sb);
                    break;
                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.SignificantWhitespace:
                case XmlNodeType.Whitespace:
                    AppendEscapedText(sb, child.Value ?? string.Empty);
                    break;
            }
        }

        sb.Append("</").Append(element.Name).Append('>');
    }

    private static void AppendEscapedAttribute(StringBuilder sb, string value)
    {
        foreach (var c in value)
        {
            switch (c)
            {
                case '&': sb.Append("&amp;"); break;
                case '<': sb.Append("&lt;"); break;
                case '"': sb.Append("&quot;"); break;
                case '\t': sb.Append("&#x9;"); break;
                case '\n': sb.Append("&#xA;"); break;
                case '\r': sb.Append("&#xD;"); break;
                default: sb.Append(c); break;
            }
        }
    }

    private static void AppendEscapedText(StringBuilder sb, string value)
    {
        foreach (var c in value)
        {
            switch (c)
            {
                case '&': sb.Append("&amp;"); break;
                case '<': sb.Append("&lt;"); break;
                case '>': sb.Append("&gt;"); break;
                case '\r': sb.Append("&#xD;"); break;
                default: sb.Append(c); break;
            }
        }
    }
}
