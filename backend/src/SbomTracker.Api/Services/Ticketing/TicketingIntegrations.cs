using SbomTracker.Api.Services.Metrics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.Ticketing;

public sealed record TicketCreationPayload(
    string Summary,
    string Description,
    string Severity,
    bool IsKev,
    string? CorrelationId,
    IReadOnlyList<string> Labels);

public sealed record ExternalTicketResult(
    string ExternalId,
    string ExternalKey,
    string ExternalUrl,
    string ExternalStatus);

public interface ITicketingIntegration
{
    string Provider { get; }
    Task<ExternalTicketResult> CreateTicketAsync(TicketingConnectorRecord connector, string decryptedSecret, TicketCreationPayload payload, CancellationToken ct = default);
    Task<string?> FetchTicketStatusAsync(TicketingConnectorRecord connector, string decryptedSecret, string externalId, CancellationToken ct = default);
}

public sealed class ServiceNowTicketingIntegration(IHttpClientFactory httpClientFactory) : ITicketingIntegration
{
    public string Provider => "ServiceNow";

    public static (string Impact, string Urgency) MapImpactUrgency(string severity, bool isKev)
    {
        if (isKev || severity.Equals(SeverityLevels.Critical, StringComparison.OrdinalIgnoreCase))
            return ("1", "1"); // High / High -> Priority 1
        if (severity.Equals(SeverityLevels.High, StringComparison.OrdinalIgnoreCase))
            return ("2", "1");
        if (severity.Equals(SeverityLevels.Medium, StringComparison.OrdinalIgnoreCase))
            return ("2", "2");
        return ("3", "3");
    }

    public static string MapStateToFindingStatus(string snowState) => snowState.Trim().ToLowerInvariant() switch
    {
        "1" or "new" => FindingStatuses.Assigned,
        "2" or "in progress" or "active" => FindingStatuses.InProgress,
        "6" or "resolved" => FindingStatuses.Mitigated,
        "7" or "closed" => FindingStatuses.Resolved,
        _ => FindingStatuses.InProgress
    };

    public async Task<ExternalTicketResult> CreateTicketAsync(
        TicketingConnectorRecord connector,
        string decryptedSecret,
        TicketCreationPayload payload,
        CancellationToken ct = default)
    {
        var cfg = JsonSerializer.Deserialize(connector.ConfigJson, AppJsonSerializerContext.Default.ServiceNowConfig) ?? new ServiceNowConfig();
        var table = string.IsNullOrWhiteSpace(cfg.Table) ? "incident" : cfg.Table;
        var (impact, urgency) = MapImpactUrgency(payload.Severity, payload.IsKev);

        var body = new ServiceNowCreateRequest
        {
            ShortDescription = payload.Summary,
            Description = payload.Description,
            Impact = impact,
            Urgency = urgency,
            Category = cfg.Category ?? "Security",
            AssignmentGroup = cfg.AssignmentGroup,
            CorrelationId = payload.CorrelationId
        };

        var client = httpClientFactory.CreateClient("ticketing");
        var url = $"{connector.BaseUrl.TrimEnd('/')}/api/now/table/{Uri.EscapeDataString(table)}";
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        ApplyAuth(req, connector, decryptedSecret);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Content = new StringContent(
            JsonSerializer.Serialize(body, AppJsonSerializerContext.Default.ServiceNowCreateRequest),
            Encoding.UTF8, "application/json");

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var json = await resp.Content.ReadAsStringAsync(ct);
        var envelope = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.ServiceNowRecordEnvelope);
        var result = envelope?.Result ?? throw new InvalidOperationException("Invalid ServiceNow create response.");

        var ticketUrl = $"{connector.BaseUrl.TrimEnd('/')}/nav_to.do?uri={Uri.EscapeDataString($"{table}.do?sys_id={result.SysId}")}";
        return new ExternalTicketResult(result.SysId, result.Number, ticketUrl, result.State ?? "New");
    }

    public async Task<string?> FetchTicketStatusAsync(
        TicketingConnectorRecord connector,
        string decryptedSecret,
        string externalId,
        CancellationToken ct = default)
    {
        var cfg = JsonSerializer.Deserialize(connector.ConfigJson, AppJsonSerializerContext.Default.ServiceNowConfig) ?? new ServiceNowConfig();
        var table = string.IsNullOrWhiteSpace(cfg.Table) ? "incident" : cfg.Table;
        var client = httpClientFactory.CreateClient("ticketing");
        var url = $"{connector.BaseUrl.TrimEnd('/')}/api/now/table/{Uri.EscapeDataString(table)}/{Uri.EscapeDataString(externalId)}?sysparm_fields=sys_id,number,state";

        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        ApplyAuth(req, connector, decryptedSecret);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var resp = await client.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;
        var json = await resp.Content.ReadAsStringAsync(ct);
        var envelope = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.ServiceNowRecordEnvelope);
        return envelope?.Result?.State;
    }

    private static void ApplyAuth(HttpRequestMessage req, TicketingConnectorRecord connector, string secret)
    {
        if (connector.AuthType.Equals("Bearer", StringComparison.OrdinalIgnoreCase))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        else
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{connector.Username}:{secret}")));
    }
}

public sealed class JiraTicketingIntegration(IHttpClientFactory httpClientFactory) : ITicketingIntegration
{
    public string Provider => "Jira";

    public static string MapPriority(string severity, bool isKev)
    {
        if (isKev || severity.Equals(SeverityLevels.Critical, StringComparison.OrdinalIgnoreCase)) return "Highest";
        if (severity.Equals(SeverityLevels.High, StringComparison.OrdinalIgnoreCase)) return "High";
        if (severity.Equals(SeverityLevels.Medium, StringComparison.OrdinalIgnoreCase)) return "Medium";
        return "Low";
    }

    public static string MapStatusToFindingStatus(string jiraStatus) => jiraStatus.Trim().ToLowerInvariant() switch
    {
        "done" or "closed" or "resolved" => FindingStatuses.Resolved,
        "in progress" or "in review" => FindingStatuses.InProgress,
        // Risk acceptance needs an analyst, a justification and an expiry, so an external
        // "won't fix" never becomes AcceptedRisk; it leaves the finding open for triage.
        "won't fix" or "declined" => FindingStatuses.Assigned,
        _ => FindingStatuses.Assigned
    };

    public async Task<ExternalTicketResult> CreateTicketAsync(
        TicketingConnectorRecord connector,
        string decryptedSecret,
        TicketCreationPayload payload,
        CancellationToken ct = default)
    {
        var cfg = JsonSerializer.Deserialize(connector.ConfigJson, AppJsonSerializerContext.Default.JiraConfig) ?? new JiraConfig();
        var apiVersion = cfg.ApiVersion == "3" ? "3" : "2";
        var labels = new List<string>(cfg.Labels ?? ["sbom-security"]);
        labels.AddRange(payload.Labels);
        if (payload.IsKev) labels.Add("cisa-kev");

        var createReq = new JiraCreateIssueRequest
        {
            Fields = new JiraIssueFields
            {
                Project = new JiraKeyRef { Key = cfg.ProjectKey },
                IssueType = new JiraNameRef { Name = cfg.IssueType },
                Summary = payload.Summary,
                Description = payload.Description,
                Priority = new JiraNameRef { Name = MapPriority(payload.Severity, payload.IsKev) },
                Labels = labels.Distinct().ToList()
            }
        };

        var client = httpClientFactory.CreateClient("ticketing");
        var url = $"{connector.BaseUrl.TrimEnd('/')}/rest/api/{apiVersion}/issue";
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        ApplyAuth(req, connector, decryptedSecret);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Content = new StringContent(
            JsonSerializer.Serialize(createReq, AppJsonSerializerContext.Default.JiraCreateIssueRequest),
            Encoding.UTF8, "application/json");

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var json = await resp.Content.ReadAsStringAsync(ct);
        var created = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.JiraCreateIssueResponse)
            ?? throw new InvalidOperationException("Invalid Jira create issue response.");

        var browseUrl = $"{connector.BaseUrl.TrimEnd('/')}/browse/{created.Key}";
        return new ExternalTicketResult(created.Id, created.Key, browseUrl, "Open");
    }

    public async Task<string?> FetchTicketStatusAsync(
        TicketingConnectorRecord connector,
        string decryptedSecret,
        string externalId,
        CancellationToken ct = default)
    {
        var cfg = JsonSerializer.Deserialize(connector.ConfigJson, AppJsonSerializerContext.Default.JiraConfig) ?? new JiraConfig();
        var apiVersion = cfg.ApiVersion == "3" ? "3" : "2";
        var client = httpClientFactory.CreateClient("ticketing");
        var url = $"{connector.BaseUrl.TrimEnd('/')}/rest/api/{apiVersion}/issue/{Uri.EscapeDataString(externalId)}?fields=status";

        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        ApplyAuth(req, connector, decryptedSecret);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var resp = await client.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;
        var json = await resp.Content.ReadAsStringAsync(ct);
        var issue = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.JiraIssueGetResponse);
        return issue?.Fields?.Status?.Name;
    }

    private static void ApplyAuth(HttpRequestMessage req, TicketingConnectorRecord connector, string secret)
    {
        if (connector.AuthType.Equals("Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(connector.Username))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        else
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{connector.Username}:{secret}")));
    }
}

public sealed class TicketingService(
    ISbomStore store,
    ISecretProtector secretProtector,
    IEnumerable<ITicketingIntegration> integrations,
    ILogger<TicketingService> logger)
{
    public async Task<LinkedTicketRecord> CreateTicketForFindingAsync(
        Guid connectorId,
        VulnerabilityFindingRecord finding,
        RepositoryRecord repo,
        string createdBy,
        string? summaryOverride = null,
        string? descriptionOverride = null,
        CancellationToken ct = default)
    {
        var connector = await store.GetTicketingConnectorAsync(connectorId, ct)
            ?? throw new KeyNotFoundException("Ticketing connector not found.");
        if (!connector.IsEnabled)
            throw new InvalidOperationException("Ticketing connector is disabled.");
        var impl = integrations.FirstOrDefault(i => i.Provider.Equals(connector.Provider, StringComparison.OrdinalIgnoreCase))
            ?? throw new NotSupportedException($"Unsupported ticketing provider: {connector.Provider}");

        var secret = await secretProtector.UnprotectAsync(connector.SecretEncrypted, ct);
        var summary = summaryOverride ?? $"[{finding.Severity}{(finding.IsKev ? "/KEV" : "")}] {finding.CveId} in {repo.Name} ({finding.PackageName}@{finding.PackageVersion})";
        var description = descriptionOverride ?? $"""
            Repository: {repo.ProjectName}/{repo.Name}
            CVE: {finding.CveId}
            Package: {finding.PackageName} {finding.PackageVersion} ({finding.Ecosystem})
            PURL: {finding.PackagePurl}
            Fixed Version: {(string.IsNullOrEmpty(finding.FixedVersion) ? "Not yet available" : finding.FixedVersion)}
            Priority Score: {finding.PriorityScore}/100 | CVSS: {finding.CvssScore:0.0} | EPSS: {finding.EpssScore:P1}
            CISA KEV: {(finding.IsKev ? $"YES (Due {finding.KevDueDate})" : "No")} | pwn.watch Active: {(finding.PwnWatchActive ? "YES" : "No")}
            SLA Target: {finding.SlaDueAt:yyyy-MM-dd}

            {finding.Description}
            """;

        var ext = await impl.CreateTicketAsync(connector, secret,
            new TicketCreationPayload(summary, description, finding.Severity, finding.IsKev, finding.Id.ToString(), [finding.Ecosystem, finding.CveId]), ct);

        var ticket = await store.CreateLinkedTicketAsync(new LinkedTicketRecord(
            Guid.NewGuid(), connector.Id, connector.Provider, ext.ExternalId, ext.ExternalKey, ext.ExternalUrl,
            ext.ExternalStatus, finding.Id, null, createdBy, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        await store.AddAuditLogAsync(null, createdBy, "TicketCreated", "Finding", finding.Id.ToString(),
            $"{{\"provider\":\"{AuditJson.S(connector.Provider)}\",\"key\":\"{AuditJson.S(ext.ExternalKey)}\"}}", ct);
        return ticket;
    }

    public async Task<LinkedTicketRecord> CreateTicketForReportAsync(
        Guid connectorId,
        SbomReportRecord report,
        RepositoryRecord repo,
        IReadOnlyList<VulnerabilityFindingRecord> findings,
        string createdBy,
        string? summaryOverride = null,
        string? descriptionOverride = null,
        CancellationToken ct = default)
    {
        var connector = await store.GetTicketingConnectorAsync(connectorId, ct)
            ?? throw new KeyNotFoundException("Ticketing connector not found.");
        if (!connector.IsEnabled)
            throw new InvalidOperationException("Ticketing connector is disabled.");
        var impl = integrations.FirstOrDefault(i => i.Provider.Equals(connector.Provider, StringComparison.OrdinalIgnoreCase))
            ?? throw new NotSupportedException($"Unsupported ticketing provider: {connector.Provider}");

        var secret = await secretProtector.UnprotectAsync(connector.SecretEncrypted, ct);
        var hasKev = findings.Any(f => f.IsKev);
        var highestSev = findings.OrderByDescending(f => SeverityLevels.Rank(f.Severity)).FirstOrDefault()?.Severity ?? SeverityLevels.Medium;
        var summary = summaryOverride ?? $"[SBOM Remediation] {report.Title} ({findings.Count} findings)";
        var topCves = string.Join(", ", findings.OrderByDescending(f => f.PriorityScore).Take(10).Select(f => $"{f.CveId} ({f.Severity})"));
        var description = descriptionOverride ?? $"""
            SBOM Remediation Report: {report.Title}
            Repository: {repo.ProjectName}/{repo.Name}
            Total Findings: {findings.Count} (KEV: {findings.Count(f => f.IsKev)}, Critical: {findings.Count(f => f.Severity == SeverityLevels.Critical)})
            SLA Due Date: {report.SlaDueAt:yyyy-MM-dd}
            Notes: {report.Notes}
            Top CVEs: {topCves}
            """;

        var ext = await impl.CreateTicketAsync(connector, secret,
            new TicketCreationPayload(summary, description, highestSev, hasKev, report.Id.ToString(), ["sbom-report"]), ct);

        var ticket = await store.CreateLinkedTicketAsync(new LinkedTicketRecord(
            Guid.NewGuid(), connector.Id, connector.Provider, ext.ExternalId, ext.ExternalKey, ext.ExternalUrl,
            ext.ExternalStatus, null, report.Id, createdBy, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        await store.AddAuditLogAsync(null, createdBy, "TicketCreated", "Report", report.Id.ToString(),
            $"{{\"provider\":\"{AuditJson.S(connector.Provider)}\",\"key\":\"{AuditJson.S(ext.ExternalKey)}\"}}", ct);
        return ticket;
    }

    public async Task EvaluateAutoTicketRulesAsync(VulnerabilityFindingRecord finding, RepositoryRecord repo, CancellationToken ct = default)
    {
        var rules = await store.ListAutoTicketRulesAsync(ct);
        var existingTickets = await store.ListLinkedTicketsAsync(findingId: finding.Id, ct: ct);

        foreach (var rule in rules.Where(r => r.IsEnabled))
        {
            if (rule.TeamId.HasValue && rule.TeamId != finding.AssignedTeamId) continue;
            if (existingTickets.Any(t => t.ConnectorId == rule.ConnectorId)) continue;

            var matched =
                (rule.TriggerOnKev && finding.IsKev) ||
                (rule.TriggerOnPwnWatch && finding.PwnWatchActive) ||
                SeverityLevels.Rank(finding.Severity) >= SeverityLevels.Rank(rule.MinSeverity);

            if (!matched) continue;

            try
            {
                await CreateTicketForFindingAsync(rule.ConnectorId, finding, repo, $"auto-rule:{rule.Name}", ct: ct);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Auto-ticket rule {Rule} failed for finding {Cve}", rule.Name, finding.CveId);
            }
        }
    }

    public async Task SyncAllLinkedTicketsAsync(CancellationToken ct = default)
    {
        var connectors = (await store.ListTicketingConnectorsAsync(ct)).Where(c => c.IsEnabled).ToDictionary(c => c.Id);
        var tickets = await store.ListLinkedTicketsAsync(ct: ct);

        foreach (var ticket in tickets)
        {
            if (!connectors.TryGetValue(ticket.ConnectorId, out var conn)) continue;
            var impl = integrations.FirstOrDefault(i => i.Provider.Equals(conn.Provider, StringComparison.OrdinalIgnoreCase));
            if (impl is null) continue;

            try
            {
                var secret = await secretProtector.UnprotectAsync(conn.SecretEncrypted, ct);
                var status = await impl.FetchTicketStatusAsync(conn, secret, ticket.ExternalId, ct);
                if (!string.IsNullOrWhiteSpace(status) && !status.Equals(ticket.ExternalStatus, StringComparison.OrdinalIgnoreCase))
                {
                    await ApplyInboundTicketStatusAsync(ticket, conn.Provider, status, ct);
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Polling sync failed for ticket {Key}", ticket.ExternalKey);
            }
        }
    }

    public async Task ApplyInboundTicketStatusAsync(LinkedTicketRecord ticket, string provider, string externalStatus, CancellationToken ct = default)
    {
        // Only a CHANGE of external status moves the finding: a replayed or duplicate delivery of the same status
        // must not undo triage done in Muster since (audit X-94d1f1ec70). Polling already behaves this way.
        if (string.Equals(ticket.ExternalStatus?.Trim(), externalStatus?.Trim(), StringComparison.OrdinalIgnoreCase))
            return;
        externalStatus ??= "";
        await store.UpdateLinkedTicketStatusAsync(ticket.Id, externalStatus, DateTimeOffset.UtcNow, ct);
        var mappedStatus = provider.Equals("ServiceNow", StringComparison.OrdinalIgnoreCase)
            ? ServiceNowTicketingIntegration.MapStateToFindingStatus(externalStatus)
            : JiraTicketingIntegration.MapStatusToFindingStatus(externalStatus);

        if (ticket.FindingId.HasValue)
        {
            var finding = await store.GetFindingByIdAsync(ticket.FindingId.Value, ct);
            var analystDecision = finding is not null &&
                (finding.Status.Equals(FindingStatuses.AcceptedRisk, StringComparison.OrdinalIgnoreCase) ||
                 finding.Status.Equals(FindingStatuses.FalsePositive, StringComparison.OrdinalIgnoreCase));
            if (finding is not null && !analystDecision && !finding.Status.Equals(mappedStatus, StringComparison.OrdinalIgnoreCase))
            {
                var synced = finding with { Status = mappedStatus, UpdatedAt = DateTimeOffset.UtcNow };
                // A ticket closed in Jira/ServiceNow is a CLAIM of a fix; it still needs proof before it counts for MTTR.
                if (mappedStatus is FindingStatuses.Resolved or FindingStatuses.Mitigated)
                {
                    var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
                    synced = ResolutionVerification.Claim(synced, mappedStatus, $"sync:{provider}", DateTimeOffset.UtcNow, repo?.LastScannedCommitSha);
                }
                else if (finding.Status is FindingStatuses.Resolved or FindingStatuses.Mitigated)
                {
                    synced = ResolutionVerification.Withdraw(synced);
                }
                await store.UpdateFindingAsync(synced, ct);
                await store.AddAuditLogAsync(null, $"sync:{provider}", "TicketStatusSynced", "Finding", finding.Id.ToString(),
                    $"{{\"externalKey\":\"{AuditJson.S(ticket.ExternalKey)}\",\"externalStatus\":\"{AuditJson.S(externalStatus)}\",\"mappedStatus\":\"{AuditJson.S(mappedStatus)}\"}}", ct);
            }
        }
    }
}
