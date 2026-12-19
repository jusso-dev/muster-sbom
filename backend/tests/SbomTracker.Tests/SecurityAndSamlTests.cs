using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Security.Saml;
using Xunit;

namespace SbomTracker.Tests;

public sealed class SecurityAndSamlTests
{
    [Fact]
    public async Task EnvelopeSecretProtector_RoundTripsAndDetectsTampering()
    {
        var kek = RandomNumberGenerator.GetBytes(32);
        var protector = new EnvelopeSecretProtector(new MasterKeyKekProvider(kek));

        var secret = "azdo-pat-super-secret-value-12345";
        var enc1 = await protector.ProtectAsync(secret);
        var enc2 = await protector.ProtectAsync(secret);

        Assert.NotEqual(enc1, enc2); // Unique random DEK + nonce per encryption
        Assert.DoesNotContain(secret, enc1);
        Assert.Equal(secret, await protector.UnprotectAsync(enc1));
        Assert.Equal(secret, await protector.UnprotectAsync(enc2));

        // Wrong KEK must fail decryption
        var wrongProtector = new EnvelopeSecretProtector(new MasterKeyKekProvider(RandomNumberGenerator.GetBytes(32)));
        await Assert.ThrowsAsync<AuthenticationTagMismatchException>(() => wrongProtector.UnprotectAsync(enc1));
    }

    [Fact]
    public void Saml2Service_VerifiesSignedAssertion_ExtractsGroupsAndRejectsTampering()
    {
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=EntraIdTestIdP", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var certPem = cert.ExportCertificatePem();

        var settings = new SamlSettingsRecord(
            EntityId: "https://sbom.contoso.com/saml/metadata",
            AcsUrl: "https://sbom.contoso.com/api/auth/saml/acs",
            SlsUrl: "https://sbom.contoso.com/api/auth/saml/sls",
            IdpEntityId: "https://sts.windows.net/test-tenant/",
            IdpSsoUrl: "https://login.microsoftonline.com/test-tenant/saml2",
            IdpSloUrl: "https://login.microsoftonline.com/test-tenant/saml2",
            IdpSigningCertPem: certPem,
            SpSigningKeyEncrypted: "",
            SpSigningCertPem: "",
            GroupClaimUri: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            GraphTenantId: "", GraphClientId: "", GraphClientSecretEncrypted: "",
            AllowIdpInitiated: true,
            UpdatedAt: DateTimeOffset.UtcNow);

        var protector = new EnvelopeSecretProtector(new MasterKeyKekProvider(RandomNumberGenerator.GetBytes(32)));
        var samlSvc = new Saml2Service(protector);

        // SP Metadata XML generation
        var metadataXml = samlSvc.GenerateSpMetadataXml(settings);
        Assert.Contains("SPSSODescriptor", metadataXml);
        Assert.Contains(settings.AcsUrl, metadataXml);

        // Build & cryptographically sign a real SAML 2.0 Response with signed Assertion
        var now = DateTimeOffset.UtcNow;
        var xml = $"""
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_1" Version="2.0" IssueInstant="{now:yyyy-MM-ddTHH:mm:ssZ}" InResponseTo="_req_123">
              <saml:Issuer>https://sts.windows.net/test-tenant/</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>
              <saml:Assertion ID="_assert_1" Version="2.0" IssueInstant="{now:yyyy-MM-ddTHH:mm:ssZ}">
                <saml:Issuer>https://sts.windows.net/test-tenant/</saml:Issuer>
                <saml:Subject>
                  <saml:NameID>jane.doe@contoso.com</saml:NameID>
                  <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                    <saml:SubjectConfirmationData InResponseTo="_req_123" NotOnOrAfter="{now.AddMinutes(5):yyyy-MM-ddTHH:mm:ssZ}" Recipient="https://sbom.contoso.com/api/auth/saml/acs" />
                  </saml:SubjectConfirmation>
                </saml:Subject>
                <saml:Conditions NotBefore="{now.AddMinutes(-1):yyyy-MM-ddTHH:mm:ssZ}" NotOnOrAfter="{now.AddMinutes(10):yyyy-MM-ddTHH:mm:ssZ}">
                  <saml:AudienceRestriction><saml:Audience>https://sbom.contoso.com/saml/metadata</saml:Audience></saml:AudienceRestriction>
                </saml:Conditions>
                <saml:AuthnStatement SessionIndex="_sess_99" />
                <saml:AttributeStatement>
                  <saml:Attribute Name="http://schemas.microsoft.com/identity/claims/objectidentifier"><saml:AttributeValue>oid-jane-123</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>jane.doe@contoso.com</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="http://schemas.microsoft.com/identity/claims/displayname"><saml:AttributeValue>Jane Doe</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups">
                    <saml:AttributeValue>group-admin-guid</saml:AttributeValue>
                    <saml:AttributeValue>group-platform-guid</saml:AttributeValue>
                  </saml:Attribute>
                </saml:AttributeStatement>
              </saml:Assertion>
            </samlp:Response>
            """;

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(xml);
        var assertionEl = (XmlElement)doc.GetElementsByTagName("Assertion", "urn:oasis:names:tc:SAML:2.0:assertion")[0]!;
        var issuerEl = assertionEl.GetElementsByTagName("Issuer", "urn:oasis:names:tc:SAML:2.0:assertion")[0];
        XmlDsigVerifier.SignEnvelopedElement(assertionEl, rsa, cert, insertAfter: issuerEl);

        var base64Signed = Convert.ToBase64String(Encoding.UTF8.GetBytes(doc.OuterXml));

        var parsed = samlSvc.ValidateSamlResponse(base64Signed, settings, expectedInResponseToValid: true);
        Assert.Equal("oid-jane-123", parsed.EntraOid);
        Assert.Equal("jane.doe@contoso.com", parsed.Email);
        Assert.Equal("Jane Doe", parsed.DisplayName);
        Assert.Equal("_sess_99", parsed.SessionIndex);
        Assert.Contains("group-admin-guid", parsed.GroupObjectIds);
        Assert.Contains("group-platform-guid", parsed.GroupObjectIds);

        // Tampering with a group ID after signing must fail signature validation!
        var tamperedXml = doc.OuterXml.Replace("group-platform-guid", "group-hacked-guid");
        var tamperedB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(tamperedXml));
        Assert.Throws<InvalidOperationException>(() =>
            samlSvc.ValidateSamlResponse(tamperedB64, settings, expectedInResponseToValid: true));

        // Invalid InResponseTo must be rejected
        Assert.Throws<InvalidOperationException>(() =>
            samlSvc.ValidateSamlResponse(base64Signed, settings, expectedInResponseToValid: false));

        // The trusted InResponseTo and assertion ID come from the signed assertion
        Assert.Equal("_req_123", parsed.InResponseTo);
        Assert.Equal("_assert_1", parsed.AssertionId);
        Assert.True(parsed.AssertionExpiresAt > now);

        // Audit F-7453fef08e / F-73468e3aac: an attacker rewriting the UNSIGNED Response InResponseTo
        // (to a request ID they started) must be rejected, because it no longer matches the signed SCD.
        // Only the (unsigned) Response root attribute is followed by '>'; the signed SCD attribute is unchanged.
        var reboundXml = doc.OuterXml.Replace("InResponseTo=\"_req_123\">", "InResponseTo=\"_attacker_req\">", StringComparison.Ordinal);
        Assert.NotEqual(doc.OuterXml, reboundXml);
        Assert.Throws<InvalidOperationException>(() =>
            samlSvc.ValidateSamlResponse(Convert.ToBase64String(Encoding.UTF8.GetBytes(reboundXml)), settings));

        // Recipient must be our ACS URL
        var wrongAcs = settings with { AcsUrl = "https://other-sp.example/acs" };
        Assert.Throws<InvalidOperationException>(() => samlSvc.ValidateSamlResponse(base64Signed, wrongAcs));

        // Expired SubjectConfirmationData must be rejected
        Assert.Throws<InvalidOperationException>(() =>
            samlSvc.ValidateSamlResponse(base64Signed, settings, now.AddMinutes(5 + 5 + 1))); // SCD NotOnOrAfter + 5 min skew
    }

    [Fact]
    public async Task SamlAssertionReplayCache_RejectsSecondUse()
    {
        var store = new InMemorySbomStore();
        var exp = DateTimeOffset.UtcNow.AddMinutes(10);
        Assert.True(await store.TryConsumeSamlAssertionIdAsync("_assert_1", exp));
        Assert.False(await store.TryConsumeSamlAssertionIdAsync("_assert_1", exp));
    }
}
