using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace SbomTracker.Api.Security.Saml;

/// <summary>
/// Pure managed, Native-AOT-safe XML DSIG verifier and signer for SAML 2.0 responses/assertions.
/// Avoids System.Security.Cryptography.Xml reflection/trim warnings and enforces XSW protections.
/// </summary>
public static class XmlDsigVerifier
{
    public const string DsNamespace = "http://www.w3.org/2000/09/xmldsig#";
    public const string ExcC14nNamespace = "http://www.w3.org/2001/10/xml-exc-c14n#";

    public static bool VerifyEnvelopedSignature(XmlElement signedElement, X509Certificate2 idpCertificate)
    {
        var signatureElement = FindDirectChildSignature(signedElement);
        if (signatureElement is null) return false;

        var signedInfo = FindChildByLocalName(signatureElement, "SignedInfo", DsNamespace);
        var signatureValueEl = FindChildByLocalName(signatureElement, "SignatureValue", DsNamespace);
        if (signedInfo is null || signatureValueEl is null) return false;

        var reference = FindChildByLocalName(signedInfo, "Reference", DsNamespace);
        if (reference is null) return false;

        // XSW protection: Reference URI must match the signed element's ID attribute (or empty URI referencing parent)
        var uri = reference.GetAttribute("URI");
        var expectedId = signedElement.GetAttribute("ID");
        if (!string.IsNullOrEmpty(uri))
        {
            if (!uri.StartsWith('#') || !string.Equals(uri[1..], expectedId, StringComparison.Ordinal))
                return false;
        }

        // Parse inclusive prefixes from Transforms (if present)
        var refInclusivePrefixes = ExtractInclusivePrefixes(reference);

        // Compute digest over canonicalized signedElement (excluding the enveloped Signature element)
        var digestMethodEl = FindChildByLocalName(reference, "DigestMethod", DsNamespace);
        var digestValueEl = FindChildByLocalName(reference, "DigestValue", DsNamespace);
        if (digestMethodEl is null || digestValueEl is null) return false;

        var digestAlg = MapDigestAlgorithm(digestMethodEl.GetAttribute("Algorithm"));
        if (digestAlg is null) return false;

        var canonicalTarget = ExclusiveC14n.Canonicalize(signedElement, refInclusivePrefixes, signatureElement);
        var computedDigest = ComputeHash(digestAlg.Value, canonicalTarget);
        var expectedDigest = Convert.FromBase64String(StripWhitespace(digestValueEl.InnerText));

        if (!CryptographicOperations.FixedTimeEquals(computedDigest, expectedDigest))
            return false;

        // Verify signature over canonicalized SignedInfo
        var c14nMethodEl = FindChildByLocalName(signedInfo, "CanonicalizationMethod", DsNamespace);
        var signedInfoInclusivePrefixes = c14nMethodEl is not null
            ? ExtractInclusivePrefixes(c14nMethodEl)
            : new HashSet<string>(StringComparer.Ordinal);

        var sigMethodEl = FindChildByLocalName(signedInfo, "SignatureMethod", DsNamespace);
        if (sigMethodEl is null) return false;

        var sigAlg = MapSignatureHashAlgorithm(sigMethodEl.GetAttribute("Algorithm"));
        if (sigAlg is null) return false;

        var canonicalSignedInfo = ExclusiveC14n.Canonicalize(signedInfo, signedInfoInclusivePrefixes);
        var signatureBytes = Convert.FromBase64String(StripWhitespace(signatureValueEl.InnerText));

        using var rsa = idpCertificate.GetRSAPublicKey();
        if (rsa is not null)
        {
            return rsa.VerifyData(canonicalSignedInfo, signatureBytes, sigAlg.Value, RSASignaturePadding.Pkcs1);
        }

        using var ecdsa = idpCertificate.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            return ecdsa.VerifyData(canonicalSignedInfo, signatureBytes, sigAlg.Value);
        }

        return false;
    }

    /// <summary>
    /// Creates an enveloped XML DSIG Signature element (RSA-SHA256 + Exc-C14N) and inserts it into the target element.
    /// Useful for signing SAML SP requests and for test fixtures generating real signed SAML assertions.
    /// </summary>
    public static void SignEnvelopedElement(XmlElement targetElement, RSA privateKey, X509Certificate2? certificate = null, XmlNode? insertAfter = null)
    {
        var doc = targetElement.OwnerDocument ?? throw new InvalidOperationException("Element has no owner document.");
        var targetId = targetElement.GetAttribute("ID");
        if (string.IsNullOrEmpty(targetId))
        {
            targetId = "_" + Guid.NewGuid().ToString("N");
            targetElement.SetAttribute("ID", targetId);
        }

        var canonicalTarget = ExclusiveC14n.Canonicalize(targetElement);
        var digest = SHA256.HashData(canonicalTarget);

        var sigEl = doc.CreateElement("ds", "Signature", DsNamespace);
        var signedInfo = doc.CreateElement("ds", "SignedInfo", DsNamespace);

        var c14nMethod = doc.CreateElement("ds", "CanonicalizationMethod", DsNamespace);
        c14nMethod.SetAttribute("Algorithm", ExcC14nNamespace);
        signedInfo.AppendChild(c14nMethod);

        var sigMethod = doc.CreateElement("ds", "SignatureMethod", DsNamespace);
        sigMethod.SetAttribute("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
        signedInfo.AppendChild(sigMethod);

        var reference = doc.CreateElement("ds", "Reference", DsNamespace);
        reference.SetAttribute("URI", "#" + targetId);

        var transforms = doc.CreateElement("ds", "Transforms", DsNamespace);
        var t1 = doc.CreateElement("ds", "Transform", DsNamespace);
        t1.SetAttribute("Algorithm", "http://www.w3.org/2000/09/xmldsig#enveloped-signature");
        transforms.AppendChild(t1);
        var t2 = doc.CreateElement("ds", "Transform", DsNamespace);
        t2.SetAttribute("Algorithm", ExcC14nNamespace);
        transforms.AppendChild(t2);
        reference.AppendChild(transforms);

        var digestMethod = doc.CreateElement("ds", "DigestMethod", DsNamespace);
        digestMethod.SetAttribute("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256");
        reference.AppendChild(digestMethod);

        var digestValue = doc.CreateElement("ds", "DigestValue", DsNamespace);
        digestValue.InnerText = Convert.ToBase64String(digest);
        reference.AppendChild(digestValue);

        signedInfo.AppendChild(reference);
        sigEl.AppendChild(signedInfo);

        // Attach temporarily so in-scope namespaces match final DOM position
        if (insertAfter is not null)
            targetElement.InsertAfter(sigEl, insertAfter);
        else
            targetElement.PrependChild(sigEl);

        var canonicalSignedInfo = ExclusiveC14n.Canonicalize(signedInfo);
        var signatureBytes = privateKey.SignData(canonicalSignedInfo, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var sigValue = doc.CreateElement("ds", "SignatureValue", DsNamespace);
        sigValue.InnerText = Convert.ToBase64String(signatureBytes);
        sigEl.AppendChild(sigValue);

        if (certificate is not null)
        {
            var keyInfo = doc.CreateElement("ds", "KeyInfo", DsNamespace);
            var x509Data = doc.CreateElement("ds", "X509Data", DsNamespace);
            var x509Cert = doc.CreateElement("ds", "X509Certificate", DsNamespace);
            x509Cert.InnerText = Convert.ToBase64String(certificate.RawData);
            x509Data.AppendChild(x509Cert);
            keyInfo.AppendChild(x509Data);
            sigEl.AppendChild(keyInfo);
        }
    }

    private static XmlElement? FindDirectChildSignature(XmlElement parent) =>
        FindChildByLocalName(parent, "Signature", DsNamespace);

    private static XmlElement? FindChildByLocalName(XmlElement parent, string localName, string ns)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement el && el.LocalName == localName && el.NamespaceURI == ns)
                return el;
        }
        return null;
    }

    private static HashSet<string> ExtractInclusivePrefixes(XmlElement parent)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        var nodes = parent.GetElementsByTagName("InclusiveNamespaces", ExcC14nNamespace);
        foreach (XmlNode node in nodes)
        {
            if (node is XmlElement el)
            {
                var list = el.GetAttribute("PrefixList");
                if (!string.IsNullOrWhiteSpace(list))
                {
                    foreach (var p in list.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                        result.Add(p);
                }
            }
        }
        return result;
    }

    private static HashAlgorithmName? MapDigestAlgorithm(string alg) => alg switch
    {
        "http://www.w3.org/2001/04/xmlenc#sha256" => HashAlgorithmName.SHA256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => HashAlgorithmName.SHA384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => HashAlgorithmName.SHA512,
        "http://www.w3.org/2000/09/xmldsig#sha1" => HashAlgorithmName.SHA1,
        _ => null
    };

    private static HashAlgorithmName? MapSignatureHashAlgorithm(string alg) => alg switch
    {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" or "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => HashAlgorithmName.SHA256,
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" or "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => HashAlgorithmName.SHA384,
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" or "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => HashAlgorithmName.SHA512,
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1" => HashAlgorithmName.SHA1,
        _ => null
    };

    private static byte[] ComputeHash(HashAlgorithmName alg, byte[] data) => alg.Name switch
    {
        "SHA256" => SHA256.HashData(data),
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        "SHA1" => SHA1.HashData(data),
        _ => throw new NotSupportedException($"Unsupported hash algorithm: {alg}")
    };

    private static string StripWhitespace(string input)
    {
        Span<char> buf = stackalloc char[Math.Min(input.Length, 4096)];
        if (input.Length <= 4096)
        {
            var idx = 0;
            foreach (var c in input)
            {
                if (!char.IsWhiteSpace(c)) buf[idx++] = c;
            }
            return new string(buf[..idx]);
        }
        return new string(input.Where(c => !char.IsWhiteSpace(c)).ToArray());
    }
}
