using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Services.Reports;

/// <summary>
/// Turns triage decisions into VEX (Vulnerability Exploitability eXchange) so customers, auditors and scanners can see
/// which vulnerabilities in an SBOM actually affect the product. Two formats:
///   OpenVEX v0.2.0           https://github.com/openvex/spec
///   CycloneDX 1.6 VEX        vulnerabilities[].analysis (state / justification / response)
///
/// Status mapping:
///   New, Assigned, InProgress                → affected / exploitable (fix pending; under_investigation / in_triage while New)
///   Resolved, Mitigated (verified)           → fixed / resolved
///   Resolved, Mitigated (not yet verified)   → affected / exploitable, with "fix claimed, awaiting verification"
///   FalsePositive, AcceptedRisk + justification → not_affected / not_affected
///   FalsePositive without justification      → not_affected / false_positive (CycloneDX) or omitted from OpenVEX
///   AcceptedRisk without justification       → affected / exploitable with response will_not_fix
/// </summary>
public static class VexExporter
{
    public sealed record VexItem(VulnerabilityFindingRecord Finding, FindingVexRecord? Vex);

    public static (string Status, string? Justification, string? Impact, string? Action) OpenVexStatement(VexItem item)
    {
        var f = item.Finding;
        // A finding's VEX statement is cleared whenever its status changes (finding_vex trigger, migration 008), so an
        // old justification can't resurface after re-triage.
        var just = VexJustifications.IsValid(item.Vex?.Justification) ? item.Vex!.Justification : null;
        var impact = string.IsNullOrWhiteSpace(item.Vex?.ImpactStatement) ? null : item.Vex!.ImpactStatement!.Trim();
        var verified = f.VerificationState == VerificationStates.Verified;

        switch (f.Status)
        {
            case FindingStatuses.Resolved or FindingStatuses.Mitigated when verified:
                return ("fixed", null, null, null);
            case FindingStatuses.Resolved or FindingStatuses.Mitigated:
                return ("affected", null, null, $"Fix claimed by the owning team ({f.Status}); awaiting verification by rescan or the security team.");
            case FindingStatuses.FalsePositive when just is not null || impact is not null:
            case FindingStatuses.AcceptedRisk when just is not null:
                return ("not_affected", just, impact, null);
            case FindingStatuses.AcceptedRisk:
                return ("affected", null, null,
                    $"Risk accepted until {f.RiskExpiresAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "further notice"}: {f.RiskAcceptanceReason}. Will not fix before then.");
            case FindingStatuses.FalsePositive:
                return ("not_affected", null, "Triaged as a false positive by the security team.", null);
            case FindingStatuses.New:
                return ("under_investigation", null, null, null);
            default:
                return ("affected", null, null, string.IsNullOrWhiteSpace(f.FixedVersion)
                    ? "Remediation in progress; no fixed version is published yet."
                    : $"Upgrade {f.PackageName} to {f.FixedVersion} or later.");
        }
    }

    public static string BuildOpenVex(RepositoryRecord repo, SbomSnapshotRecord? snapshot, IReadOnlyList<VexItem> items, string author, DateTimeOffset now)
    {
        var product = ProductId(repo, snapshot);
        var docId = "https://muster.local/vex/" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(product + "|" + now.ToUnixTimeSeconds())))[..32];
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("@context", "https://openvex.dev/ns/v0.2.0");
            w.WriteString("@id", docId);
            w.WriteString("author", author);
            w.WriteString("role", "Document Creator");
            w.WriteString("timestamp", Iso(now));
            w.WriteNumber("version", 1);
            w.WriteString("tooling", "Muster");
            w.WritePropertyName("statements");
            w.WriteStartArray();
            foreach (var item in items.OrderBy(i => i.Finding.CveId, StringComparer.Ordinal).ThenBy(i => i.Finding.PackagePurl, StringComparer.Ordinal))
            {
                var f = item.Finding;
                var (status, just, impact, action) = OpenVexStatement(item);
                w.WriteStartObject();
                w.WritePropertyName("vulnerability");
                w.WriteStartObject();
                w.WriteString("name", f.CveId);
                if (!string.IsNullOrWhiteSpace(f.AdvisoryId) && f.AdvisoryId != f.CveId)
                {
                    w.WritePropertyName("aliases");
                    w.WriteStartArray();
                    w.WriteStringValue(f.AdvisoryId);
                    w.WriteEndArray();
                }
                w.WriteEndObject();
                w.WritePropertyName("products");
                w.WriteStartArray();
                w.WriteStartObject();
                w.WriteString("@id", product);
                w.WritePropertyName("subcomponents");
                w.WriteStartArray();
                w.WriteStartObject();
                w.WriteString("@id", f.PackagePurl);
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteString("status", status);
                if (just is not null) w.WriteString("justification", just);
                if (impact is not null) w.WriteString("impact_statement", impact);
                if (action is not null) w.WriteString("action_statement", action);
                w.WriteString("timestamp", Iso(item.Vex?.UpdatedAt > f.UpdatedAt ? item.Vex!.UpdatedAt : f.UpdatedAt));
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>CycloneDX 1.6 analysis: state, justification, response, detail.</summary>
    public static (string State, string? Justification, string[] Response, string? Detail) CycloneDxAnalysis(VexItem item)
    {
        var f = item.Finding;
        var (status, just, impact, action) = OpenVexStatement(item);
        var cdxJust = just switch
        {
            VexJustifications.ComponentNotPresent => "code_not_present",
            VexJustifications.VulnerableCodeNotPresent => "code_not_present",
            VexJustifications.VulnerableCodeNotInExecutePath => "code_not_reachable",
            VexJustifications.VulnerableCodeCannotBeControlledByAdversary => "requires_environment",
            VexJustifications.InlineMitigationsAlreadyExist => "protected_by_mitigating_control",
            _ => null
        };
        return status switch
        {
            "fixed" => ("resolved", null, ["update"], $"Fix verified ({f.VerificationMethod ?? "verified"})."),
            "not_affected" when just is null && f.Status == FindingStatuses.FalsePositive => ("false_positive", null, [], impact),
            "not_affected" => ("not_affected", cdxJust, [], impact ?? just),
            "under_investigation" => ("in_triage", null, [], null),
            _ when f.Status == FindingStatuses.AcceptedRisk => ("exploitable", null, ["will_not_fix"], action),
            _ => ("exploitable", null, string.IsNullOrWhiteSpace(f.FixedVersion) ? [] : ["update"], action)
        };
    }

    public static string BuildCycloneDxVex(RepositoryRecord repo, SbomSnapshotRecord? snapshot, IReadOnlyList<VexItem> items, DateTimeOffset now)
    {
        var product = ProductId(repo, snapshot);
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("bomFormat", "CycloneDX");
            w.WriteString("specVersion", "1.6");
            w.WriteString("serialNumber", "urn:uuid:" + Guid.NewGuid());
            w.WriteNumber("version", 1);
            w.WritePropertyName("metadata");
            w.WriteStartObject();
            w.WriteString("timestamp", Iso(now));
            w.WritePropertyName("component");
            w.WriteStartObject();
            w.WriteString("type", "application");
            w.WriteString("bom-ref", product);
            w.WriteString("name", $"{repo.ProjectName}/{repo.Name}");
            if (snapshot is not null) w.WriteString("version", snapshot.CommitSha);
            w.WriteEndObject();
            w.WriteEndObject();
            w.WritePropertyName("vulnerabilities");
            w.WriteStartArray();
            foreach (var item in items.OrderBy(i => i.Finding.CveId, StringComparer.Ordinal).ThenBy(i => i.Finding.PackagePurl, StringComparer.Ordinal))
            {
                var f = item.Finding;
                var (state, just, response, detail) = CycloneDxAnalysis(item);
                w.WriteStartObject();
                w.WriteString("bom-ref", $"{f.CveId}:{f.PackagePurl}");
                w.WriteString("id", f.CveId);
                w.WritePropertyName("source");
                w.WriteStartObject();
                w.WriteString("name", f.CveId.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) ? "NVD" : "OSV");
                w.WriteString("url", f.CveId.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)
                    ? $"https://nvd.nist.gov/vuln/detail/{f.CveId}" : $"https://osv.dev/vulnerability/{f.CveId}");
                w.WriteEndObject();
                if (f.CvssScore > 0 || !string.IsNullOrWhiteSpace(f.Severity))
                {
                    w.WritePropertyName("ratings");
                    w.WriteStartArray();
                    w.WriteStartObject();
                    if (f.CvssScore > 0) w.WriteNumber("score", f.CvssScore);
                    w.WriteString("severity", CdxSeverity(f.Severity));
                    w.WriteString("method", "CVSSv31");
                    w.WriteEndObject();
                    w.WriteEndArray();
                }
                if (!string.IsNullOrWhiteSpace(f.Description)) w.WriteString("description", f.Description);
                if (!string.IsNullOrWhiteSpace(f.FixedVersion)) w.WriteString("recommendation", $"Upgrade {f.PackageName} to {f.FixedVersion} or later.");
                w.WritePropertyName("analysis");
                w.WriteStartObject();
                w.WriteString("state", state);
                if (just is not null) w.WriteString("justification", just);
                if (response.Length > 0)
                {
                    w.WritePropertyName("response");
                    w.WriteStartArray();
                    foreach (var r in response) w.WriteStringValue(r);
                    w.WriteEndArray();
                }
                if (!string.IsNullOrWhiteSpace(detail)) w.WriteString("detail", detail);
                w.WriteString("firstIssued", Iso(f.FirstSeenAt));
                w.WriteString("lastUpdated", Iso(item.Vex?.UpdatedAt > f.UpdatedAt ? item.Vex!.UpdatedAt : f.UpdatedAt));
                w.WriteEndObject();
                w.WritePropertyName("affects");
                w.WriteStartArray();
                w.WriteStartObject();
                w.WriteString("ref", f.PackagePurl);
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static string ProductId(RepositoryRecord repo, SbomSnapshotRecord? snapshot)
    {
        var url = repo.RemoteUrl.Trim();
        return snapshot is null ? url : $"{url}@{snapshot.CommitSha}";
    }

    private static string CdxSeverity(string severity) => severity.ToLowerInvariant() switch
    {
        "critical" => "critical",
        "high" => "high",
        "medium" or "moderate" => "medium",
        "low" => "low",
        "info" or "informational" => "info",
        "none" => "none",
        _ => "unknown"
    };

    private static string Iso(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
