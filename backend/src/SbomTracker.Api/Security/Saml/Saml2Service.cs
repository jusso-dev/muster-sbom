using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Security.Saml;

public sealed record SamlAssertionResult(
    string EntraOid,
    string Email,
    string DisplayName,
    string NameId,
    string? SessionIndex,
    string? InResponseTo,
    IReadOnlyList<string> GroupObjectIds,
    bool HasGroupOverage,
    string? OverageLink,
    string AssertionId = "",
    DateTimeOffset AssertionExpiresAt = default);

/// <summary>
/// AOT-safe SAML 2.0 Service Provider for Microsoft Entra ID:
/// - SP Metadata XML generation
/// - SP-initiated AuthnRequest (HTTP-Redirect + optional RSA-SHA256 signing)
/// - ACS Response validation (SP-initiated & IdP-initiated, signed Response or signed Assertion)
/// - Group claim & group overage extraction
/// - Single Logout (LogoutRequest)
/// </summary>
public sealed class Saml2Service(ISecretProtector secretProtector)
{
    private const string SamlProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string SamlAssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string SamlMetadataNs = "urn:oasis:names:tc:SAML:2.0:metadata";

    private const string OidClaimUri = "http://schemas.microsoft.com/identity/claims/objectidentifier";
    private const string EmailClaimUri = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
    private const string UpnClaimUri = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
    private const string DisplayNameClaimUri = "http://schemas.microsoft.com/identity/claims/displayname";
    private const string GivenNameClaimUri = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname";
    private const string SurnameClaimUri = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname";
    private const string GroupOverageLinkUri = "http://schemas.microsoft.com/claims/groups.link";

    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    public string GenerateSpMetadataXml(SamlSettingsRecord settings)
    {
        using var ms = new MemoryStream();
        using (var writer = XmlWriter.Create(ms, new XmlWriterSettings { Indent = true, OmitXmlDeclaration = false, Encoding = new UTF8Encoding(false) }))
        {
            writer.WriteStartDocument();
            writer.WriteStartElement("md", "EntityDescriptor", SamlMetadataNs);
            writer.WriteAttributeString("xmlns", "ds", null, XmlDsigVerifier.DsNamespace);
            writer.WriteAttributeString("entityID", settings.EntityId);

            writer.WriteStartElement("md", "SPSSODescriptor", SamlMetadataNs);
            writer.WriteAttributeString("AuthnRequestsSigned", string.IsNullOrWhiteSpace(settings.SpSigningCertPem) ? "false" : "true");
            writer.WriteAttributeString("WantAssertionsSigned", "true");
            writer.WriteAttributeString("protocolSupportEnumeration", SamlProtocolNs);

            if (!string.IsNullOrWhiteSpace(settings.SpSigningCertPem))
            {
                var rawCertBase64 = ExtractPemBase64(settings.SpSigningCertPem);
                if (!string.IsNullOrEmpty(rawCertBase64))
                {
                    writer.WriteStartElement("md", "KeyDescriptor", SamlMetadataNs);
                    writer.WriteAttributeString("use", "signing");
                    writer.WriteStartElement("ds", "KeyInfo", XmlDsigVerifier.DsNamespace);
                    writer.WriteStartElement("ds", "X509Data", XmlDsigVerifier.DsNamespace);
                    writer.WriteElementString("ds", "X509Certificate", XmlDsigVerifier.DsNamespace, rawCertBase64);
                    writer.WriteEndElement();
                    writer.WriteEndElement();
                    writer.WriteEndElement();
                }
            }

            writer.WriteStartElement("md", "SingleLogoutService", SamlMetadataNs);
            writer.WriteAttributeString("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect");
            writer.WriteAttributeString("Location", settings.SlsUrl);
            writer.WriteEndElement();

            writer.WriteStartElement("md", "NameIDFormat", SamlMetadataNs);
            writer.WriteString("urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified");
            writer.WriteEndElement();

            writer.WriteStartElement("md", "AssertionConsumerService", SamlMetadataNs);
            writer.WriteAttributeString("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
            writer.WriteAttributeString("Location", settings.AcsUrl);
            writer.WriteAttributeString("index", "0");
            writer.WriteAttributeString("isDefault", "true");
            writer.WriteEndElement();

            writer.WriteEndElement(); // SPSSODescriptor
            writer.WriteEndElement(); // EntityDescriptor
            writer.WriteEndDocument();
            writer.Flush();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public async Task<(string RequestId, string RedirectUrl)> BuildAuthnRequestRedirectAsync(
        SamlSettingsRecord settings,
        string? relayState,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(settings.IdpSsoUrl))
            throw new InvalidOperationException("Entra ID SAML IdP SSO URL is not configured.");

        var requestId = "_sbom_" + Guid.NewGuid().ToString("N");
        var issueInstant = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");

        var xml = $"""
            <samlp:AuthnRequest xmlns:samlp="{SamlProtocolNs}" xmlns:saml="{SamlAssertionNs}" ID="{requestId}" Version="2.0" IssueInstant="{issueInstant}" Destination="{XmlEscape(settings.IdpSsoUrl)}" AssertionConsumerServiceURL="{XmlEscape(settings.AcsUrl)}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
              <saml:Issuer>{XmlEscape(settings.EntityId)}</saml:Issuer>
              <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" AllowCreate="true" />
            </samlp:AuthnRequest>
            """;

        var encodedRequest = DeflateAndBase64(xml);
        var queryParts = new List<string> { $"SAMLRequest={Uri.EscapeDataString(encodedRequest)}" };
        if (!string.IsNullOrWhiteSpace(relayState))
            queryParts.Add($"RelayState={Uri.EscapeDataString(relayState)}");

        if (!string.IsNullOrWhiteSpace(settings.SpSigningKeyEncrypted))
        {
            var keyPem = await secretProtector.UnprotectAsync(settings.SpSigningKeyEncrypted, ct);
            if (!string.IsNullOrWhiteSpace(keyPem))
            {
                const string sigAlg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
                queryParts.Add($"SigAlg={Uri.EscapeDataString(sigAlg)}");
                var toSign = string.Join("&", queryParts);
                using var rsa = RSA.Create();
                rsa.ImportFromPem(keyPem);
                var sig = rsa.SignData(Encoding.UTF8.GetBytes(toSign), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                queryParts.Add($"Signature={Uri.EscapeDataString(Convert.ToBase64String(sig))}");
            }
        }

        var separator = settings.IdpSsoUrl.Contains('?') ? "&" : "?";
        return (requestId, $"{settings.IdpSsoUrl}{separator}{string.Join("&", queryParts)}");
    }

    public string? BuildLogoutRedirectUrl(SamlSettingsRecord settings, string? nameId, string? sessionIndex)
    {
        if (string.IsNullOrWhiteSpace(settings.IdpSloUrl) || string.IsNullOrWhiteSpace(nameId))
            return null;

        var requestId = "_slo_" + Guid.NewGuid().ToString("N");
        var issueInstant = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
        var sessionNode = string.IsNullOrWhiteSpace(sessionIndex)
            ? string.Empty
            : $"<samlp:SessionIndex>{XmlEscape(sessionIndex)}</samlp:SessionIndex>";

        var xml = $"""
            <samlp:LogoutRequest xmlns:samlp="{SamlProtocolNs}" xmlns:saml="{SamlAssertionNs}" ID="{requestId}" Version="2.0" IssueInstant="{issueInstant}" Destination="{XmlEscape(settings.IdpSloUrl)}">
              <saml:Issuer>{XmlEscape(settings.EntityId)}</saml:Issuer>
              <saml:NameID>{XmlEscape(nameId)}</saml:NameID>
              {sessionNode}
            </samlp:LogoutRequest>
            """;

        var encoded = DeflateAndBase64(xml);
        var sep = settings.IdpSloUrl.Contains('?') ? "&" : "?";
        return $"{settings.IdpSloUrl}{sep}SAMLRequest={Uri.EscapeDataString(encoded)}";
    }

    /// <summary>
    /// Back-compat overload: rejects a solicited response when the caller could not match a pending request.
    /// </summary>
    public SamlAssertionResult ValidateSamlResponse(
        string samlResponseBase64,
        SamlSettingsRecord settings,
        bool expectedInResponseToValid,
        DateTimeOffset? nowOverride = null)
    {
        var result = ValidateSamlResponse(samlResponseBase64, settings, nowOverride);
        if (result.InResponseTo is not null && !expectedInResponseToValid)
            throw new InvalidOperationException("SAML InResponseTo does not match a pending AuthnRequest or has expired.");
        return result;
    }

    /// <summary>
    /// Validates signature, issuer, Conditions and the Bearer SubjectConfirmation. Returns the InResponseTo value
    /// that the signature covers (SubjectConfirmationData when the Assertion is signed, the Response attribute when
    /// the Response is signed). The caller MUST consume exactly that request ID (one-time) and record AssertionId
    /// in a replay cache until AssertionExpiresAt.
    /// </summary>
    public SamlAssertionResult ValidateSamlResponse(
        string samlResponseBase64,
        SamlSettingsRecord settings,
        DateTimeOffset? nowOverride = null)
    {
        if (string.IsNullOrWhiteSpace(settings.IdpSigningCertPem))
            throw new InvalidOperationException("IdP signing certificate is not configured.");

        var rawXml = Encoding.UTF8.GetString(Convert.FromBase64String(samlResponseBase64));
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using (var sr = new StringReader(rawXml))
        using (var xr = XmlReader.Create(sr, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
        {
            doc.Load(xr);
        }

        var responseEl = doc.DocumentElement
            ?? throw new InvalidOperationException("Empty SAML response XML.");
        if (responseEl.LocalName != "Response" || responseEl.NamespaceURI != SamlProtocolNs)
            throw new InvalidOperationException("Root element is not a SAML 2.0 Response.");

        // Check StatusCode == Success
        var statusCodeEl = FindDescendant(responseEl, "StatusCode", SamlProtocolNs);
        var statusValue = statusCodeEl?.GetAttribute("Value");
        if (!string.Equals(statusValue, "urn:oasis:names:tc:SAML:2.0:status:Success", StringComparison.Ordinal))
            throw new InvalidOperationException($"SAML authentication failed with status: {statusValue}");

        // Load IdP signing cert(s)
        using var idpCert = X509Certificate2.CreateFromPem(settings.IdpSigningCertPem);

        // Locate direct child Assertion (prevents XSW attacks via nested duplicate assertions)
        var assertions = FindDirectChildren(responseEl, "Assertion", SamlAssertionNs);
        if (assertions.Count != 1)
            throw new InvalidOperationException($"Expected exactly 1 SAML Assertion, found {assertions.Count}.");
        var assertionEl = assertions[0];

        // Verify cryptographic XML signature on Response or Assertion (at least one must verify)
        var responseSigValid = XmlDsigVerifier.VerifyEnvelopedSignature(responseEl, idpCert);
        var assertionSigValid = XmlDsigVerifier.VerifyEnvelopedSignature(assertionEl, idpCert);
        if (!responseSigValid && !assertionSigValid)
            throw new InvalidOperationException("SAML XML signature verification failed.");

        // Validate Issuer
        var issuerEl = FindDirectChild(assertionEl, "Issuer", SamlAssertionNs) ?? FindDirectChild(responseEl, "Issuer", SamlAssertionNs);
        if (!string.IsNullOrWhiteSpace(settings.IdpEntityId) &&
            !string.Equals(issuerEl?.InnerText?.Trim(), settings.IdpEntityId.Trim(), StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"SAML Issuer mismatch. Expected '{settings.IdpEntityId}', got '{issuerEl?.InnerText}'.");
        }

        var now = nowOverride ?? DateTimeOffset.UtcNow;

        // Validate Conditions (NotBefore, NotOnOrAfter, AudienceRestriction) — all required.
        var conditionsEl = FindDirectChild(assertionEl, "Conditions", SamlAssertionNs)
            ?? throw new InvalidOperationException("SAML assertion has no Conditions element.");
        if (string.IsNullOrEmpty(conditionsEl.GetAttribute("NotOnOrAfter")))
            throw new InvalidOperationException("SAML assertion Conditions has no NotOnOrAfter.");
        if (FindDirectChild(conditionsEl, "AudienceRestriction", SamlAssertionNs) is null)
            throw new InvalidOperationException("SAML assertion has no AudienceRestriction.");
        {
            var notBeforeStr = conditionsEl.GetAttribute("NotBefore");
            if (!string.IsNullOrEmpty(notBeforeStr) && DateTimeOffset.TryParse(notBeforeStr, out var notBefore))
            {
                if (now + ClockSkew < notBefore)
                    throw new InvalidOperationException("SAML assertion is not yet valid (NotBefore).");
            }

            var notOnOrAfterStr = conditionsEl.GetAttribute("NotOnOrAfter");
            if (!string.IsNullOrEmpty(notOnOrAfterStr) && DateTimeOffset.TryParse(notOnOrAfterStr, out var notOnOrAfter))
            {
                if (now - ClockSkew >= notOnOrAfter)
                    throw new InvalidOperationException("SAML assertion has expired (NotOnOrAfter).");
            }

            var audienceRestriction = FindDirectChild(conditionsEl, "AudienceRestriction", SamlAssertionNs);
            if (audienceRestriction is not null)
            {
                var audiences = FindDirectChildren(audienceRestriction, "Audience", SamlAssertionNs)
                    .Select(a => a.InnerText.Trim())
                    .ToList();
                if (audiences.Count == 0 || !audiences.Contains(settings.EntityId, StringComparer.Ordinal))
                    throw new InvalidOperationException($"SAML Audience restriction mismatch. Expected '{settings.EntityId}'.");
            }
        }

        // Subject / NameID
        var subjectEl = FindDirectChild(assertionEl, "Subject", SamlAssertionNs);
        var nameId = FindDirectChild(subjectEl, "NameID", SamlAssertionNs)?.InnerText.Trim() ?? string.Empty;

        // Bearer SubjectConfirmation: Recipient must be our ACS and NotOnOrAfter must hold.
        var bearer = FindDirectChildren(subjectEl ?? assertionEl, "SubjectConfirmation", SamlAssertionNs)
            .FirstOrDefault(sc => sc.GetAttribute("Method") == "urn:oasis:names:tc:SAML:2.0:cm:bearer")
            ?? throw new InvalidOperationException("SAML assertion has no bearer SubjectConfirmation.");
        var scd = FindDirectChild(bearer, "SubjectConfirmationData", SamlAssertionNs)
            ?? throw new InvalidOperationException("SAML bearer SubjectConfirmation has no SubjectConfirmationData.");
        var recipient = scd.GetAttribute("Recipient");
        if (string.IsNullOrEmpty(recipient) || !string.Equals(recipient.Trim(), settings.AcsUrl.Trim(), StringComparison.Ordinal))
            throw new InvalidOperationException("SAML SubjectConfirmationData Recipient does not match this ACS URL.");
        var scdNotOnOrAfterStr = scd.GetAttribute("NotOnOrAfter");
        if (string.IsNullOrEmpty(scdNotOnOrAfterStr) || !DateTimeOffset.TryParse(scdNotOnOrAfterStr, out var scdNotOnOrAfter))
            throw new InvalidOperationException("SAML SubjectConfirmationData has no valid NotOnOrAfter.");
        if (now - ClockSkew >= scdNotOnOrAfter)
            throw new InvalidOperationException("SAML SubjectConfirmationData has expired.");

        // InResponseTo bound by the signature: inside the signed Assertion, or on the signed Response.
        var scdInResponseTo = scd.GetAttribute("InResponseTo");
        var responseInResponseTo = responseEl.GetAttribute("InResponseTo");
        string inResponseTo;
        if (assertionSigValid)
        {
            inResponseTo = scdInResponseTo;
            // An unsigned Response attribute may not claim a different (or any extra) request.
            if (!string.IsNullOrEmpty(responseInResponseTo) && responseInResponseTo != scdInResponseTo)
                throw new InvalidOperationException("SAML Response InResponseTo does not match the signed SubjectConfirmationData.");
        }
        else
        {
            inResponseTo = responseInResponseTo;
            if (!string.IsNullOrEmpty(scdInResponseTo) && scdInResponseTo != responseInResponseTo)
                throw new InvalidOperationException("SAML SubjectConfirmationData InResponseTo does not match the Response.");
        }
        if (string.IsNullOrEmpty(inResponseTo) && !settings.AllowIdpInitiated)
            throw new InvalidOperationException("IdP-initiated SAML login is disabled by policy.");

        var assertionId = assertionEl.GetAttribute("ID");
        if (string.IsNullOrWhiteSpace(assertionId))
            throw new InvalidOperationException("SAML assertion has no ID.");
        var conditionsNotOnOrAfter = DateTimeOffset.Parse(conditionsEl.GetAttribute("NotOnOrAfter"));
        var assertionExpiresAt = (conditionsNotOnOrAfter > scdNotOnOrAfter ? conditionsNotOnOrAfter : scdNotOnOrAfter) + ClockSkew;

        // AuthnStatement / SessionIndex
        var authnStmt = FindDirectChild(assertionEl, "AuthnStatement", SamlAssertionNs);
        var sessionIndex = authnStmt?.GetAttribute("SessionIndex");

        // Extract attributes
        var claims = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var attrStmt = FindDirectChild(assertionEl, "AttributeStatement", SamlAssertionNs);
        if (attrStmt is not null)
        {
            foreach (var attrEl in FindDirectChildren(attrStmt, "Attribute", SamlAssertionNs))
            {
                var attrName = attrEl.GetAttribute("Name");
                if (string.IsNullOrWhiteSpace(attrName)) continue;
                if (!claims.TryGetValue(attrName, out var values))
                {
                    values = [];
                    claims[attrName] = values;
                }
                foreach (var valEl in FindDirectChildren(attrEl, "AttributeValue", SamlAssertionNs))
                {
                    if (!string.IsNullOrWhiteSpace(valEl.InnerText))
                        values.Add(valEl.InnerText.Trim());
                }
            }
        }

        var oid = GetFirstClaim(claims, OidClaimUri) ?? nameId;
        var email = GetFirstClaim(claims, EmailClaimUri) ?? GetFirstClaim(claims, UpnClaimUri) ?? nameId;
        var displayName = GetFirstClaim(claims, DisplayNameClaimUri)
            ?? BuildName(GetFirstClaim(claims, GivenNameClaimUri), GetFirstClaim(claims, SurnameClaimUri))
            ?? email;

        if (string.IsNullOrWhiteSpace(oid) || string.IsNullOrWhiteSpace(email))
            throw new InvalidOperationException("SAML assertion missing required user identifier/email claims.");

        var groupClaimUri = string.IsNullOrWhiteSpace(settings.GroupClaimUri)
            ? "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
            : settings.GroupClaimUri;

        var groups = claims.TryGetValue(groupClaimUri, out var gList) ? gList.Distinct(StringComparer.OrdinalIgnoreCase).ToList() : [];
        var overageLink = GetFirstClaim(claims, GroupOverageLinkUri);
        var hasOverage = !string.IsNullOrWhiteSpace(overageLink);

        return new SamlAssertionResult(
            oid, email, displayName, nameId,
            string.IsNullOrWhiteSpace(sessionIndex) ? null : sessionIndex,
            string.IsNullOrWhiteSpace(inResponseTo) ? null : inResponseTo,
            groups, hasOverage, overageLink, assertionId, assertionExpiresAt);
    }

    private static string? GetFirstClaim(Dictionary<string, List<string>> claims, string key) =>
        claims.TryGetValue(key, out var list) && list.Count > 0 ? list[0] : null;

    private static string? BuildName(string? given, string? surname)
    {
        var combined = $"{given} {surname}".Trim();
        return string.IsNullOrWhiteSpace(combined) ? null : combined;
    }

    private static string DeflateAndBase64(string text)
    {
        var raw = Encoding.UTF8.GetBytes(text);
        using var ms = new MemoryStream();
        using (var deflate = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(raw, 0, raw.Length);
        }
        return Convert.ToBase64String(ms.ToArray());
    }

    private static string ExtractPemBase64(string pem) =>
        string.Concat(pem.Split('\n', '\r', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => !l.StartsWith("-----", StringComparison.Ordinal))
            .Select(l => l.Trim()));

    private static string XmlEscape(string value) =>
        System.Security.SecurityElement.Escape(value) ?? value;

    private static XmlElement? FindDirectChild(XmlElement? parent, string localName, string ns)
    {
        if (parent is null) return null;
        foreach (XmlNode n in parent.ChildNodes)
        {
            if (n is XmlElement el && el.LocalName == localName && el.NamespaceURI == ns) return el;
        }
        return null;
    }

    private static List<XmlElement> FindDirectChildren(XmlElement parent, string localName, string ns)
    {
        var list = new List<XmlElement>();
        foreach (XmlNode n in parent.ChildNodes)
        {
            if (n is XmlElement el && el.LocalName == localName && el.NamespaceURI == ns) list.Add(el);
        }
        return list;
    }

    private static XmlElement? FindDescendant(XmlElement parent, string localName, string ns)
    {
        var nodes = parent.GetElementsByTagName(localName, ns);
        return nodes.Count > 0 ? nodes[0] as XmlElement : null;
    }
}
