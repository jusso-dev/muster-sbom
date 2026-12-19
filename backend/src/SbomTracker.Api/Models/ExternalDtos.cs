using System.Text.Json.Serialization;

namespace SbomTracker.Api.Models;

// =============================================================================
// CycloneDX 1.6 JSON Models (AOT Source-Generated)
// =============================================================================

public sealed class CycloneDxBom
{
    [JsonPropertyName("bomFormat")] public string BomFormat { get; set; } = "CycloneDX";
    [JsonPropertyName("specVersion")] public string SpecVersion { get; set; } = "1.6";
    [JsonPropertyName("serialNumber")] public string SerialNumber { get; set; } = string.Empty;
    [JsonPropertyName("version")] public int Version { get; set; } = 1;
    [JsonPropertyName("metadata")] public CycloneDxMetadata Metadata { get; set; } = new();
    [JsonPropertyName("components")] public List<CycloneDxComponent> Components { get; set; } = [];
    [JsonPropertyName("dependencies")] public List<CycloneDxDependency> Dependencies { get; set; } = [];
}

public sealed class CycloneDxMetadata
{
    [JsonPropertyName("timestamp")] public string Timestamp { get; set; } = string.Empty;
    [JsonPropertyName("component")] public CycloneDxComponent? Component { get; set; }
    [JsonPropertyName("tools")] public CycloneDxTools? Tools { get; set; }
}

public sealed class CycloneDxTools
{
    [JsonPropertyName("components")] public List<CycloneDxToolComponent> Components { get; set; } = [];
}

public sealed class CycloneDxToolComponent
{
    [JsonPropertyName("type")] public string Type { get; set; } = "application";
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("version")] public string Version { get; set; } = "1.0.0";
}

public sealed class CycloneDxComponent
{
    [JsonPropertyName("bom-ref")] public string? BomRef { get; set; }
    [JsonPropertyName("type")] public string Type { get; set; } = "library";
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("version")] public string Version { get; set; } = string.Empty;
    [JsonPropertyName("purl")] public string? Purl { get; set; }
    [JsonPropertyName("scope")] public string? Scope { get; set; }
    [JsonPropertyName("licenses")] public List<CycloneDxLicenseChoice>? Licenses { get; set; }
    [JsonPropertyName("properties")] public List<CycloneDxProperty>? Properties { get; set; }
}

public sealed class CycloneDxLicenseChoice
{
    [JsonPropertyName("license")] public CycloneDxLicense? License { get; set; }
    [JsonPropertyName("expression")] public string? Expression { get; set; }
}

public sealed class CycloneDxLicense
{
    [JsonPropertyName("id")] public string? Id { get; set; }
    [JsonPropertyName("name")] public string? Name { get; set; }
}

public sealed class CycloneDxProperty
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("value")] public string Value { get; set; } = string.Empty;
}

public sealed class CycloneDxDependency
{
    [JsonPropertyName("ref")] public string Ref { get; set; } = string.Empty;
    [JsonPropertyName("dependsOn")] public List<string>? DependsOn { get; set; }
}

// =============================================================================
// SPDX 2.3 JSON Models (AOT Source-Generated)
// =============================================================================

public sealed class SpdxDocument
{
    [JsonPropertyName("spdxVersion")] public string SpdxVersion { get; set; } = "SPDX-2.3";
    [JsonPropertyName("dataLicense")] public string DataLicense { get; set; } = "CC0-1.0";
    [JsonPropertyName("SPDXID")] public string SpdxId { get; set; } = "SPDXRef-DOCUMENT";
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("documentNamespace")] public string DocumentNamespace { get; set; } = string.Empty;
    [JsonPropertyName("creationInfo")] public SpdxCreationInfo CreationInfo { get; set; } = new();
    [JsonPropertyName("packages")] public List<SpdxPackage> Packages { get; set; } = [];
    [JsonPropertyName("relationships")] public List<SpdxRelationship> Relationships { get; set; } = [];
}

public sealed class SpdxCreationInfo
{
    [JsonPropertyName("created")] public string Created { get; set; } = string.Empty;
    [JsonPropertyName("creators")] public List<string> Creators { get; set; } = [];
}

public sealed class SpdxPackage
{
    [JsonPropertyName("SPDXID")] public string SpdxId { get; set; } = string.Empty;
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("versionInfo")] public string VersionInfo { get; set; } = string.Empty;
    [JsonPropertyName("downloadLocation")] public string DownloadLocation { get; set; } = "NOASSERTION";
    [JsonPropertyName("filesAnalyzed")] public bool FilesAnalyzed { get; set; } = false;
    [JsonPropertyName("licenseConcluded")] public string LicenseConcluded { get; set; } = "NOASSERTION";
    [JsonPropertyName("licenseDeclared")] public string LicenseDeclared { get; set; } = "NOASSERTION";
    [JsonPropertyName("externalRefs")] public List<SpdxExternalRef>? ExternalRefs { get; set; }
}

public sealed class SpdxExternalRef
{
    [JsonPropertyName("referenceCategory")] public string ReferenceCategory { get; set; } = "PACKAGE-MANAGER";
    [JsonPropertyName("referenceType")] public string ReferenceType { get; set; } = "purl";
    [JsonPropertyName("referenceLocator")] public string ReferenceLocator { get; set; } = string.Empty;
}

public sealed class SpdxRelationship
{
    [JsonPropertyName("spdxElementId")] public string SpdxElementId { get; set; } = string.Empty;
    [JsonPropertyName("relationshipType")] public string RelationshipType { get; set; } = "DEPENDS_ON";
    [JsonPropertyName("relatedSpdxElement")] public string RelatedSpdxElement { get; set; } = string.Empty;
}

// =============================================================================
// External API Payloads (Azure DevOps, Graph, Threat Feeds, Scanners, Ticketing)
// =============================================================================

public sealed class AzDoProjectsResponse
{
    [JsonPropertyName("value")] public List<AzDoProjectItem> Value { get; set; } = [];
}

public sealed class AzDoProjectItem
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
}

public sealed class AzDoReposResponse
{
    [JsonPropertyName("value")] public List<AzDoRepoItem> Value { get; set; } = [];
}

public sealed class AzDoRepoItem
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("defaultBranch")] public string? DefaultBranch { get; set; }
    [JsonPropertyName("remoteUrl")] public string RemoteUrl { get; set; } = string.Empty;
    [JsonPropertyName("isDisabled")] public bool IsDisabled { get; set; }
    [JsonPropertyName("project")] public AzDoProjectItem? Project { get; set; }
}

public sealed class AzDoRefsResponse
{
    [JsonPropertyName("value")] public List<AzDoRefItem> Value { get; set; } = [];
}

public sealed class AzDoRefItem
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("objectId")] public string ObjectId { get; set; } = string.Empty;
}

public sealed class OAuthTokenResponse
{
    [JsonPropertyName("access_token")] public string AccessToken { get; set; } = string.Empty;
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; set; }
}

public sealed class GraphGetMemberGroupsRequest
{
    [JsonPropertyName("securityEnabledOnly")] public bool SecurityEnabledOnly { get; set; } = false;
}

public sealed class GraphGetMemberGroupsResponse
{
    [JsonPropertyName("value")] public List<string> Value { get; set; } = [];
}

// Trivy JSON output
public sealed class TrivyReport
{
    [JsonPropertyName("Results")] public List<TrivyResult>? Results { get; set; }
}

public sealed class TrivyResult
{
    [JsonPropertyName("Target")] public string? Target { get; set; }
    [JsonPropertyName("Type")] public string? Type { get; set; }
    [JsonPropertyName("Vulnerabilities")] public List<TrivyVulnerability>? Vulnerabilities { get; set; }
}

public sealed class TrivyVulnerability
{
    [JsonPropertyName("VulnerabilityID")] public string VulnerabilityId { get; set; } = string.Empty;
    [JsonPropertyName("PkgName")] public string PkgName { get; set; } = string.Empty;
    [JsonPropertyName("PkgID")] public string? PkgId { get; set; }
    [JsonPropertyName("InstalledVersion")] public string InstalledVersion { get; set; } = string.Empty;
    [JsonPropertyName("FixedVersion")] public string? FixedVersion { get; set; }
    [JsonPropertyName("Title")] public string? Title { get; set; }
    [JsonPropertyName("Description")] public string? Description { get; set; }
    [JsonPropertyName("Severity")] public string? Severity { get; set; }
    [JsonPropertyName("PrimaryURL")] public string? PrimaryUrl { get; set; }
    [JsonPropertyName("PkgIdentifier")] public TrivyPkgIdentifier? PkgIdentifier { get; set; }
}

public sealed class TrivyPkgIdentifier
{
    [JsonPropertyName("PURL")] public string? Purl { get; set; }
}

// OSV-Scanner JSON output & OSV API
public sealed class OsvScannerReport
{
    [JsonPropertyName("results")] public List<OsvScannerResult>? Results { get; set; }
}

public sealed class OsvScannerResult
{
    [JsonPropertyName("packages")] public List<OsvScannerPackageEntry>? Packages { get; set; }
}

public sealed class OsvScannerPackageEntry
{
    [JsonPropertyName("package")] public OsvPackageInfo? Package { get; set; }
    [JsonPropertyName("vulnerabilities")] public List<OsvVuln>? Vulnerabilities { get; set; }
}

public sealed class OsvPackageInfo
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("version")] public string Version { get; set; } = string.Empty;
    [JsonPropertyName("ecosystem")] public string Ecosystem { get; set; } = string.Empty;
    [JsonPropertyName("purl")] public string? Purl { get; set; }
}

public sealed class OsvBatchQueryRequest
{
    [JsonPropertyName("queries")] public List<OsvQueryItem> Queries { get; set; } = [];
}

public sealed class OsvQueryItem
{
    [JsonPropertyName("package")] public OsvQueryPackage Package { get; set; } = new();
    [JsonPropertyName("version")] public string? Version { get; set; }
}

public sealed class OsvQueryPackage
{
    [JsonPropertyName("purl")] public string Purl { get; set; } = string.Empty;
}

public sealed class OsvBatchQueryResponse
{
    [JsonPropertyName("results")] public List<OsvQueryResult>? Results { get; set; }
}

public sealed class OsvQueryResult
{
    [JsonPropertyName("vulns")] public List<OsvVuln>? Vulns { get; set; }
}

public sealed class OsvVuln
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("aliases")] public List<string>? Aliases { get; set; }
    [JsonPropertyName("summary")] public string? Summary { get; set; }
    [JsonPropertyName("details")] public string? Details { get; set; }
    [JsonPropertyName("published")] public string? Published { get; set; }
    [JsonPropertyName("modified")] public string? Modified { get; set; }
    [JsonPropertyName("severity")] public List<OsvSeverity>? Severity { get; set; }
    [JsonPropertyName("database_specific")] public OsvDatabaseSpecific? DatabaseSpecific { get; set; }
    [JsonPropertyName("affected")] public List<OsvAffected>? Affected { get; set; }
    [JsonPropertyName("references")] public List<OsvReference>? References { get; set; }
}

public sealed class OsvDatabaseSpecific
{
    [JsonPropertyName("severity")] public string? Severity { get; set; }
}

public sealed class OsvSeverity
{
    [JsonPropertyName("type")] public string Type { get; set; } = string.Empty;
    [JsonPropertyName("score")] public string Score { get; set; } = string.Empty;
}

public sealed class OsvAffected
{
    [JsonPropertyName("package")] public OsvPackageInfo? Package { get; set; }
    [JsonPropertyName("ranges")] public List<OsvRange>? Ranges { get; set; }
}

public sealed class OsvRange
{
    [JsonPropertyName("events")] public List<OsvRangeEvent>? Events { get; set; }
}

public sealed class OsvRangeEvent
{
    [JsonPropertyName("introduced")] public string? Introduced { get; set; }
    [JsonPropertyName("fixed")] public string? Fixed { get; set; }
}

public sealed class OsvReference
{
    [JsonPropertyName("type")] public string? Type { get; set; }
    [JsonPropertyName("url")] public string? Url { get; set; }
}

// CISA KEV catalog
public sealed class CisaKevCatalog
{
    [JsonPropertyName("catalogVersion")] public string? CatalogVersion { get; set; }
    [JsonPropertyName("vulnerabilities")] public List<CisaKevEntry> Vulnerabilities { get; set; } = [];
}

public sealed class CisaKevEntry
{
    [JsonPropertyName("cveID")] public string CveId { get; set; } = string.Empty;
    [JsonPropertyName("vendorProject")] public string? VendorProject { get; set; }
    [JsonPropertyName("product")] public string? Product { get; set; }
    [JsonPropertyName("vulnerabilityName")] public string? VulnerabilityName { get; set; }
    [JsonPropertyName("dateAdded")] public string? DateAdded { get; set; }
    [JsonPropertyName("shortDescription")] public string? ShortDescription { get; set; }
    [JsonPropertyName("dueDate")] public string? DueDate { get; set; }
    [JsonPropertyName("knownRansomwareCampaignUse")] public string? KnownRansomwareCampaignUse { get; set; }
}

// FIRST EPSS response
public sealed class EpssApiResponse
{
    [JsonPropertyName("data")] public List<EpssItem> Data { get; set; } = [];
}

public sealed class EpssItem
{
    [JsonPropertyName("cve")] public string Cve { get; set; } = string.Empty;
    [JsonPropertyName("epss")] public string Epss { get; set; } = "0";
    [JsonPropertyName("percentile")] public string Percentile { get; set; } = "0";
}

// pwn.watch & cve.now & generic threat feed payloads
public sealed class PwnWatchResponse
{
    [JsonPropertyName("items")] public List<PwnWatchItem>? Items { get; set; }
    [JsonPropertyName("data")] public List<PwnWatchItem>? Data { get; set; }
}

public sealed class PwnWatchItem
{
    [JsonPropertyName("id")] public string? Id { get; set; }
    [JsonPropertyName("cve")] public string? Cve { get; set; }
    [JsonPropertyName("cve_id")] public string? CveId { get; set; }
    [JsonPropertyName("title")] public string? Title { get; set; }
    [JsonPropertyName("summary")] public string? Summary { get; set; }
    [JsonPropertyName("url")] public string? Url { get; set; }
    [JsonPropertyName("active_exploitation")] public bool ActiveExploitation { get; set; } = true;
    [JsonPropertyName("severity")] public string? Severity { get; set; }
    [JsonPropertyName("tags")] public List<string>? Tags { get; set; }
}

public sealed class CveNowResponse
{
    [JsonPropertyName("cves")] public List<CveNowItem>? Cves { get; set; }
    [JsonPropertyName("items")] public List<CveNowItem>? Items { get; set; }
}

public sealed class CveNowItem
{
    [JsonPropertyName("id")] public string? Id { get; set; }
    [JsonPropertyName("cve")] public string? Cve { get; set; }
    [JsonPropertyName("title")] public string? Title { get; set; }
    [JsonPropertyName("description")] public string? Description { get; set; }
    [JsonPropertyName("severity")] public string? Severity { get; set; }
    [JsonPropertyName("statedSeverity")] public string? StatedSeverity { get; set; }
    [JsonPropertyName("cvss")] public double? Cvss { get; set; }
    [JsonPropertyName("kev")] public bool? Kev { get; set; }
    [JsonPropertyName("fix")] public List<string>? Fix { get; set; }
    [JsonPropertyName("trending")] public bool Trending { get; set; } = true;
    [JsonPropertyName("url")] public string? Url { get; set; }
    [JsonPropertyName("published")] public string? Published { get; set; }
}

// Ticketing payloads (ServiceNow & Jira)
public sealed class ServiceNowConfig
{
    [JsonPropertyName("table")] public string Table { get; set; } = "incident"; // incident | sn_vul_vulnerable_item
    [JsonPropertyName("assignmentGroup")] public string? AssignmentGroup { get; set; }
    [JsonPropertyName("category")] public string? Category { get; set; } = "Security";
}

public sealed class ServiceNowCreateRequest
{
    [JsonPropertyName("short_description")] public string ShortDescription { get; set; } = string.Empty;
    [JsonPropertyName("description")] public string Description { get; set; } = string.Empty;
    [JsonPropertyName("impact")] public string Impact { get; set; } = "2";
    [JsonPropertyName("urgency")] public string Urgency { get; set; } = "2";
    [JsonPropertyName("category")] public string? Category { get; set; }
    [JsonPropertyName("assignment_group")] public string? AssignmentGroup { get; set; }
    [JsonPropertyName("correlation_id")] public string? CorrelationId { get; set; }
}

public sealed class ServiceNowRecordEnvelope
{
    [JsonPropertyName("result")] public ServiceNowRecordItem? Result { get; set; }
}

public sealed class ServiceNowRecordItem
{
    [JsonPropertyName("sys_id")] public string SysId { get; set; } = string.Empty;
    [JsonPropertyName("number")] public string Number { get; set; } = string.Empty;
    [JsonPropertyName("state")] public string? State { get; set; }
}

public sealed class ServiceNowWebhookPayload
{
    [JsonPropertyName("sys_id")] public string SysId { get; set; } = string.Empty;
    [JsonPropertyName("number")] public string? Number { get; set; }
    [JsonPropertyName("state")] public string State { get; set; } = string.Empty;
}

public sealed class JiraConfig
{
    [JsonPropertyName("projectKey")] public string ProjectKey { get; set; } = "SEC";
    [JsonPropertyName("issueType")] public string IssueType { get; set; } = "Bug";
    [JsonPropertyName("apiVersion")] public string ApiVersion { get; set; } = "2"; // 2 (Data Center/Cloud) or 3 (Cloud)
    [JsonPropertyName("labels")] public List<string>? Labels { get; set; }
    [JsonPropertyName("customFields")] public Dictionary<string, string>? CustomFields { get; set; }
}

public sealed class JiraCreateIssueRequest
{
    [JsonPropertyName("fields")] public JiraIssueFields Fields { get; set; } = new();
}

public sealed class JiraIssueFields
{
    [JsonPropertyName("project")] public JiraKeyRef Project { get; set; } = new();
    [JsonPropertyName("issuetype")] public JiraNameRef IssueType { get; set; } = new();
    [JsonPropertyName("summary")] public string Summary { get; set; } = string.Empty;
    [JsonPropertyName("description")] public string Description { get; set; } = string.Empty;
    [JsonPropertyName("priority")] public JiraNameRef? Priority { get; set; }
    [JsonPropertyName("labels")] public List<string>? Labels { get; set; }
}

public sealed class JiraKeyRef
{
    [JsonPropertyName("key")] public string Key { get; set; } = string.Empty;
}

public sealed class JiraNameRef
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
}

public sealed class JiraCreateIssueResponse
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("key")] public string Key { get; set; } = string.Empty;
    [JsonPropertyName("self")] public string? Self { get; set; }
}

public sealed class JiraIssueGetResponse
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("key")] public string Key { get; set; } = string.Empty;
    [JsonPropertyName("fields")] public JiraIssueStatusFields? Fields { get; set; }
}

public sealed class JiraIssueStatusFields
{
    [JsonPropertyName("status")] public JiraNameRef? Status { get; set; }
}

public sealed class JiraWebhookPayload
{
    [JsonPropertyName("webhookEvent")] public string? WebhookEvent { get; set; }
    [JsonPropertyName("issue")] public JiraIssueGetResponse? Issue { get; set; }
}

// Notification payloads
public sealed class OutboundNotificationPayload
{
    [JsonPropertyName("event")] public string Event { get; set; } = string.Empty;
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("message")] public string Message { get; set; } = string.Empty;
    [JsonPropertyName("severity")] public string Severity { get; set; } = "Info";
    [JsonPropertyName("url")] public string? Url { get; set; }
    [JsonPropertyName("timestamp")] public DateTimeOffset Timestamp { get; set; }
}

public sealed class SlackWebhookPayload
{
    [JsonPropertyName("text")] public string Text { get; set; } = string.Empty;
}

public sealed class TeamsWebhookPayload
{
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("text")] public string Text { get; set; } = string.Empty;
    [JsonPropertyName("themeColor")] public string ThemeColor { get; set; } = "4F46E5";
}

// Key Vault wrap/unwrap REST payloads
public sealed class KeyVaultKeyOperationRequest
{
    [JsonPropertyName("alg")] public string Alg { get; set; } = "A256KW";
    [JsonPropertyName("value")] public string Value { get; set; } = string.Empty;
}

public sealed class KeyVaultKeyOperationResponse
{
    [JsonPropertyName("value")] public string Value { get; set; } = string.Empty;
}

public sealed class EnvelopeCiphertext
{
    [JsonPropertyName("v")] public int Version { get; set; } = 1;
    [JsonPropertyName("provider")] public string Provider { get; set; } = "MasterKey";
    [JsonPropertyName("wrappedDek")] public string WrappedDek { get; set; } = string.Empty;
    [JsonPropertyName("nonce")] public string Nonce { get; set; } = string.Empty;
    [JsonPropertyName("tag")] public string Tag { get; set; } = string.Empty;
    [JsonPropertyName("ciphertext")] public string Ciphertext { get; set; } = string.Empty;
}

public sealed class SmtpConfig
{
    [JsonPropertyName("port")] public int Port { get; set; } = 587;
    [JsonPropertyName("useSsl")] public bool UseSsl { get; set; } = true;
    [JsonPropertyName("username")] public string? Username { get; set; }
    [JsonPropertyName("fromAddress")] public string FromAddress { get; set; } = "sbom-tracker@local";
    [JsonPropertyName("toAddresses")] public List<string> ToAddresses { get; set; } = [];
}

// Azure Communication Services Email REST API (2023-03-31)
public sealed class AcsSendEmailRequest
{
    [JsonPropertyName("senderAddress")] public string SenderAddress { get; set; } = string.Empty;
    [JsonPropertyName("content")] public AcsEmailContent Content { get; set; } = new();
    [JsonPropertyName("recipients")] public AcsEmailRecipients Recipients { get; set; } = new();
}

public sealed class AcsEmailContent
{
    [JsonPropertyName("subject")] public string Subject { get; set; } = string.Empty;
    [JsonPropertyName("plainText")] public string PlainText { get; set; } = string.Empty;
    [JsonPropertyName("html")] public string Html { get; set; } = string.Empty;
}

public sealed class AcsEmailRecipients
{
    [JsonPropertyName("to")] public List<AcsEmailAddress> To { get; set; } = [];
}

public sealed class AcsEmailAddress
{
    [JsonPropertyName("address")] public string Address { get; set; } = string.Empty;
    [JsonPropertyName("displayName")] public string? DisplayName { get; set; }
}

public sealed class AcsSendEmailResponse
{
    [JsonPropertyName("id")] public string? Id { get; set; }
    [JsonPropertyName("status")] public string? Status { get; set; }
}

// =============================================================================
// GitHub REST payloads (github.com and GitHub Enterprise Server, API version 2022-11-28)
// =============================================================================

public sealed class GitHubRepoItem
{
    [JsonPropertyName("id")] public long Id { get; set; }
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("full_name")] public string FullName { get; set; } = string.Empty;
    [JsonPropertyName("default_branch")] public string? DefaultBranch { get; set; }
    [JsonPropertyName("clone_url")] public string CloneUrl { get; set; } = string.Empty;
    [JsonPropertyName("archived")] public bool Archived { get; set; }
    [JsonPropertyName("disabled")] public bool Disabled { get; set; }
    [JsonPropertyName("fork")] public bool Fork { get; set; }
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("topics")] public List<string>? Topics { get; set; }
    [JsonPropertyName("owner")] public GitHubOwner? Owner { get; set; }
}

public sealed class GitHubOwner
{
    [JsonPropertyName("login")] public string Login { get; set; } = string.Empty;
    [JsonPropertyName("type")] public string? Type { get; set; }
}

public sealed class GitHubInstallationReposResponse
{
    [JsonPropertyName("total_count")] public int TotalCount { get; set; }
    [JsonPropertyName("repositories")] public List<GitHubRepoItem> Repositories { get; set; } = [];
}

public sealed class GitHubBranchResponse
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("commit")] public GitHubCommitRef? Commit { get; set; }
}

public sealed class GitHubCommitRef
{
    [JsonPropertyName("sha")] public string Sha { get; set; } = string.Empty;
}

public sealed class GitHubInstallationTokenResponse
{
    [JsonPropertyName("token")] public string Token { get; set; } = string.Empty;
    [JsonPropertyName("expires_at")] public DateTimeOffset ExpiresAt { get; set; }
}

public sealed class GitHubJwtHeader
{
    [JsonPropertyName("alg")] public string Alg { get; set; } = "RS256";
    [JsonPropertyName("typ")] public string Typ { get; set; } = "JWT";
}

public sealed class GitHubJwtPayload
{
    [JsonPropertyName("iat")] public long Iat { get; set; }
    [JsonPropertyName("exp")] public long Exp { get; set; }
    [JsonPropertyName("iss")] public string Iss { get; set; } = string.Empty;
}
