using SbomTracker.Api.Services.Metrics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.Notifications;

/// <summary>
/// Pure Native-AOT Azure Communication Services (ACS) Email REST client using official HMAC-SHA256 request signing.
/// Zero reflection, zero third-party SDK trim warnings.
/// </summary>
public sealed class AzureCommunicationEmailClient(IHttpClientFactory httpClientFactory)
{
    public const string ApiVersion = "2023-03-31";

    public static (string EndpointUrl, string AccessKey) ParseConnectionString(string connectionString)
    {
        var endpoint = "";
        var accessKey = "";
        foreach (var part in connectionString.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = part.IndexOf('=');
            if (idx <= 0) continue;
            var k = part[..idx].Trim();
            var v = part[(idx + 1)..].Trim();
            if (k.Equals("endpoint", StringComparison.OrdinalIgnoreCase)) endpoint = v.TrimEnd('/');
            else if (k.Equals("accesskey", StringComparison.OrdinalIgnoreCase)) accessKey = v;
        }
        return (endpoint, accessKey);
    }

    public static (string DateHeader, string ContentHash, string AuthorizationHeader) ComputeHmacAuthHeaders(
        string method,
        Uri requestUri,
        string bodyJson,
        string base64AccessKey,
        DateTimeOffset? utcNow = null)
    {
        var now = (utcNow ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var dateHeader = now.ToString("r", CultureInfo.InvariantCulture);
        var contentHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(bodyJson)));
        var pathAndQuery = requestUri.PathAndQuery;
        var host = requestUri.Authority;

        var stringToSign = $"{method.ToUpperInvariant()}\n{pathAndQuery}\n{dateHeader};{host};{contentHash}";
        var keyBytes = Convert.FromBase64String(base64AccessKey.Trim());
        var signature = Convert.ToBase64String(HMACSHA256.HashData(keyBytes, Encoding.UTF8.GetBytes(stringToSign)));
        var authHeader = $"HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature={signature}";
        return (dateHeader, contentHash, authHeader);
    }

    public async Task<(bool Ok, string? MessageId, string? Error)> SendAsync(
        string endpointUrl,
        string accessKey,
        string senderAddress,
        IReadOnlyList<string> recipients,
        string subject,
        string htmlBody,
        string plainTextBody,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(endpointUrl) || string.IsNullOrWhiteSpace(accessKey) || string.IsNullOrWhiteSpace(senderAddress))
            return (false, null, "Azure Communication Services endpoint, access key, and sender address are required.");

        if (recipients.Count == 0)
            return (false, null, "No recipients specified.");

        var uri = new Uri($"{endpointUrl.TrimEnd('/')}/emails:send?api-version={ApiVersion}");
        var payload = new AcsSendEmailRequest
        {
            SenderAddress = senderAddress.Trim(),
            Content = new AcsEmailContent
            {
                Subject = subject,
                Html = htmlBody,
                PlainText = plainTextBody
            },
            Recipients = new AcsEmailRecipients
            {
                To = recipients.Select(r => new AcsEmailAddress { Address = r.Trim() }).ToList()
            }
        };

        var json = JsonSerializer.Serialize(payload, AppJsonSerializerContext.Default.AcsSendEmailRequest);
        var (dateHeader, contentHash, authHeader) = ComputeHmacAuthHeaders("POST", uri, json, accessKey);

        using var req = new HttpRequestMessage(HttpMethod.Post, uri);
        req.Headers.Add("x-ms-date", dateHeader);
        req.Headers.Add("x-ms-content-sha256", contentHash);
        req.Headers.TryAddWithoutValidation("Authorization", authHeader);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");

        var client = httpClientFactory.CreateClient("notifications");
        using var resp = await client.SendAsync(req, ct);
        var respBody = await resp.Content.ReadAsStringAsync(ct);

        if (!resp.IsSuccessStatusCode)
            return (false, null, $"ACS Email HTTP {(int)resp.StatusCode}: {respBody}");

        var parsed = JsonSerializer.Deserialize(respBody, AppJsonSerializerContext.Default.AcsSendEmailResponse);
        var opId = parsed?.Id ?? (resp.Headers.TryGetValues("x-ms-request-id", out var vals) ? vals.FirstOrDefault() : null);
        return (true, opId, null);
    }

    public async Task<(bool Ok, string Status, string? Error)> WaitForOperationAsync(
        string endpointUrl,
        string accessKey,
        string operationId,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        var deadline = DateTimeOffset.UtcNow + (timeout ?? TimeSpan.FromSeconds(45));
        var uri = new Uri($"{endpointUrl.TrimEnd('/')}/emails/operations/{Uri.EscapeDataString(operationId)}?api-version={ApiVersion}");
        var client = httpClientFactory.CreateClient("notifications");

        while (DateTimeOffset.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            var (dateHeader, contentHash, authHeader) = ComputeHmacAuthHeaders("GET", uri, "", accessKey);
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.Add("x-ms-date", dateHeader);
            req.Headers.Add("x-ms-content-sha256", contentHash);
            req.Headers.TryAddWithoutValidation("Authorization", authHeader);

            using var resp = await client.SendAsync(req, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode)
                return (false, "Failed", $"ACS Status HTTP {(int)resp.StatusCode}: {body}");

            var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.AcsSendEmailResponse);
            var status = parsed?.Status ?? "Unknown";
            if (status.Equals("Succeeded", StringComparison.OrdinalIgnoreCase))
                return (true, status, null);
            if (status.Equals("Failed", StringComparison.OrdinalIgnoreCase) || status.Equals("Canceled", StringComparison.OrdinalIgnoreCase))
                return (false, status, body);

            await Task.Delay(TimeSpan.FromSeconds(2), ct);
        }

        return (true, "Running", null);
    }
}

public static class EmailTemplateRenderer
{
    public static (string Subject, string Html, string PlainText) Render(
        EmailTemplateRecord template,
        Dictionary<string, string> variables,
        IReadOnlyList<VulnerabilityFindingRecord>? topFindings = null)
    {
        var vars = new Dictionary<string, string>(variables, StringComparer.OrdinalIgnoreCase)
        {
            ["primary_color"] = SanitizeColor(template.PrimaryColor, "#4F46E5"),
            ["accent_color"] = SanitizeColor(template.AccentColor, "#22D3EE"),
            ["background_color"] = SanitizeColor(template.BackgroundColor, "#0F172A"),
            ["findings_table"] = BuildFindingsTableHtml(topFindings ?? [])
        };

        var subject = Substitute(template.SubjectTemplate, vars, htmlEncode: false);
        // Template markup is admin-authored HTML; every variable VALUE is encoded except the
        // pre-rendered findings table, whose cells are already encoded by BuildFindingsTableHtml.
        var innerHtml = Substitute(template.BodyHtmlTemplate, vars, htmlEncode: true, rawHtmlKeys: RawHtmlVariables);
        var headerTitle = Substitute(template.HeaderTitle, vars, htmlEncode: true);
        var footerText = Substitute(template.FooterText, vars, htmlEncode: true);

        var primary = vars["primary_color"];
        var accent = vars["accent_color"];
        var bg = vars["background_color"];
        var toneColor = template.Tone switch
        {
            "Urgent" => "#DC2626",
            "Firm" => "#D97706",
            "Executive" => "#0284C7",
            _ => "#4F46E5"
        };

        var logoBlock = !string.IsNullOrWhiteSpace(template.LogoUrl)
            ? $"<img src=\"{WebUtility.HtmlEncode(template.LogoUrl)}\" alt=\"Logo\" width=\"32\" height=\"32\" style=\"display:inline-block;border:0;border-radius:6px;vertical-align:middle;margin-right:10px;\" />"
            : "";

        var fullHtml = $$"""
            <!DOCTYPE html>
            <html lang="en" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width,initial-scale=1.0" />
              <meta http-equiv="X-UA-Compatible" content="IE=edge" />
              <meta name="x-apple-disable-message-reformatting" />
              <meta name="format-detection" content="telephone=no,address=no,email=no,date=no,url=no" />
              <title>{{WebUtility.HtmlEncode(subject)}}</title>
              <style type="text/css">
                html, body { margin:0 !important; padding:0 !important; width:100% !important; background-color:{{bg}}; -webkit-text-size-adjust:100%; -ms-text-size-adjust:100%; }
                table, td { border-collapse:collapse; mso-table-lspace:0pt; mso-table-rspace:0pt; }
                img { border:0; outline:none; text-decoration:none; -ms-interpolation-mode:bicubic; max-width:100%; }
                a { color:{{accent}}; }
                p { margin:0 0 12px 0; }
                ul { margin:0 0 14px 0; padding-left:20px; }
                li { margin:0 0 6px 0; }
                code { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:12px; background-color:#1E293B; color:#F8FAFC; padding:1px 5px; border-radius:4px; word-break:break-all; }
                .wrap-text { word-break:break-word !important; overflow-wrap:anywhere !important; }
                @media only screen and (max-width: 600px) {
                  .outer-pad { padding:10px 6px !important; }
                  .card-pad { padding:16px 14px !important; }
                  .header-pad { padding:16px 14px !important; }
                  .footer-pad { padding:14px 14px !important; }
                  .stack-col { display:block !important; width:100% !important; text-align:left !important; padding-top:8px !important; }
                  .h1-title { font-size:17px !important; line-height:1.3 !important; }
                  .btn-link { display:block !important; text-align:center !important; width:100% !important; box-sizing:border-box !important; }
                }
              </style>
            </head>
            <body width="100%" bgcolor="{{bg}}" style="margin:0;padding:0;width:100%;background-color:{{bg}};font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#E2E8F0;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="{{bg}}" style="width:100%;background-color:{{bg}};margin:0;padding:0;">
                <tr>
                  <td align="center" class="outer-pad" style="padding:20px 12px;">
                    <!--[if mso]>
                    <table role="presentation" width="600" cellspacing="0" cellpadding="0" border="0" align="center"><tr><td>
                    <![endif]-->
                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#111827" style="max-width:600px;width:100%;margin:0 auto;table-layout:fixed;background-color:#111827;border:1px solid #1E293B;border-radius:12px;overflow:hidden;">
                      <tr>
                        <td height="5" bgcolor="{{primary}}" style="height:5px;line-height:5px;font-size:1px;background-color:{{primary}};background:linear-gradient(90deg,{{primary}},{{accent}});">&nbsp;</td>
                      </tr>
                      <tr>
                        <td class="header-pad" bgcolor="#111827" style="padding:20px 24px;border-bottom:1px solid #1E293B;">
                          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;">
                            <tr>
                              <td valign="middle" class="wrap-text" style="text-align:left;">
                                {{logoBlock}}<span class="h1-title" style="font-size:18px;font-weight:700;line-height:1.3;color:#FFFFFF;vertical-align:middle;">{{headerTitle}}</span>
                              </td>
                              <td valign="middle" align="right" width="96" class="stack-col" style="text-align:right;white-space:nowrap;">
                                <span style="display:inline-block;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;line-height:1;background-color:{{toneColor}};color:#FFFFFF;text-transform:uppercase;letter-spacing:0.04em;">{{WebUtility.HtmlEncode(template.Tone)}}</span>
                              </td>
                            </tr>
                          </table>
                        </td>
                      </tr>
                      <tr>
                        <td class="card-pad wrap-text" bgcolor="#111827" style="padding:22px 24px;font-size:14px;line-height:1.6;color:#CBD5E1;">
                          {{innerHtml}}
                        </td>
                      </tr>
                      <tr>
                        <td class="footer-pad wrap-text" bgcolor="#0B1120" style="padding:14px 24px;background-color:#0B1120;border-top:1px solid #1E293B;font-size:11px;line-height:1.5;color:#64748B;">
                          {{footerText}}
                        </td>
                      </tr>
                    </table>
                    <!--[if mso]>
                    </td></tr></table>
                    <![endif]-->
                  </td>
                </tr>
              </table>
            </body>
            </html>
            """;

        var plain = Regex.Replace(innerHtml, "<[^>]+>", " ");
        plain = WebUtility.HtmlDecode(Regex.Replace(plain, @"\s+", " ").Trim());
        return (subject, fullHtml, plain);
    }

    public static string FormatMttr(double? hours)
    {
        if (!hours.HasValue) return "N/A";
        if (hours.Value < 48) return $"{hours.Value:0.1}h";
        return $"{hours.Value / 24.0:0.1}d";
    }

    private static string BuildFindingsTableHtml(IReadOnlyList<VulnerabilityFindingRecord> findings)
    {
        if (findings.Count == 0) return string.Empty;
        var ordered = findings.OrderByDescending(x => x.PriorityScore).Take(10).ToList();
        var sb = new StringBuilder();
        sb.Append("""
            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin-top:14px;table-layout:fixed;">
              <tr>
                <td style="padding-bottom:8px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:#94A3B8;">
                  Top Prioritised Findings
                </td>
              </tr>
            """);

        foreach (var f in ordered)
        {
            var sevBg = f.Severity switch
            {
                SeverityLevels.Critical => "#991B1B",
                SeverityLevels.High => "#B45309",
                SeverityLevels.Medium => "#1D4ED8",
                _ => "#334155"
            };
            var kevBadge = f.IsKev
                ? "&nbsp;<span style=\"display:inline-block;background-color:#DC2626;color:#FFFFFF;padding:2px 6px;border-radius:4px;font-size:10px;font-weight:700;line-height:1.2;\">CISA KEV</span>"
                : "";
            var fixText = string.IsNullOrEmpty(f.FixedVersion) ? "No fix yet" : WebUtility.HtmlEncode(f.FixedVersion);
            var slaText = f.SlaDueAt.HasValue ? f.SlaDueAt.Value.UtcDateTime.ToString("yyyy-MM-dd") : "—";

            sb.Append($"""
              <tr>
                <td style="padding-bottom:10px;">
                  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#0F172A" style="width:100%;table-layout:fixed;background-color:#0F172A;border:1px solid #1E293B;border-radius:8px;">
                    <tr>
                      <td class="wrap-text" style="padding:12px 14px;">
                        <div style="margin-bottom:6px;line-height:1.6;">
                          <span style="display:inline-block;background-color:#1E293B;color:#F8FAFC;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700;line-height:1.2;">P{f.PriorityScore}</span>&nbsp;<span style="display:inline-block;background-color:{sevBg};color:#FFFFFF;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700;line-height:1.2;">{WebUtility.HtmlEncode(f.Severity)}</span>{kevBadge}&nbsp;<strong style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:13px;color:#F8FAFC;word-break:break-all;">{WebUtility.HtmlEncode(f.CveId)}</strong>
                        </div>
                        <div style="font-size:13px;line-height:1.5;color:#E2E8F0;margin-bottom:6px;word-break:break-word;">
                          <span style="color:#94A3B8;">Package:</span> <strong>{WebUtility.HtmlEncode(f.PackageName)}@{WebUtility.HtmlEncode(f.PackageVersion)}</strong> <span style="color:#64748B;">({WebUtility.HtmlEncode(f.Ecosystem)})</span><br />
                          <span style="color:#94A3B8;">Fix:</span> <strong style="color:#34D399;">{fixText}</strong>
                        </div>
                        <div style="font-size:11px;line-height:1.5;color:#94A3B8;border-top:1px solid #1E293B;padding-top:6px;">
                          First Reported: <strong style="color:#CBD5E1;">{f.FirstSeenAt.UtcDateTime:yyyy-MM-dd}</strong> &nbsp;&middot;&nbsp; Last Reported: <strong style="color:#CBD5E1;">{f.LastSeenAt.UtcDateTime:yyyy-MM-dd}</strong> &nbsp;&middot;&nbsp; SLA: <strong style="color:#CBD5E1;">{slaText}</strong>
                        </div>
                      </td>
                    </tr>
                  </table>
                </td>
              </tr>
            """);
        }

        if (findings.Count > ordered.Count)
        {
            sb.Append($"""
              <tr>
                <td style="padding-top:2px;font-size:11px;color:#94A3B8;">
                  Showing top {ordered.Count} of {findings.Count} open findings. Open Muster for the complete list.
                </td>
              </tr>
            """);
        }

        sb.Append("</table>");
        return sb.ToString();
    }

    private static readonly HashSet<string> RawHtmlVariables = new(StringComparer.Ordinal) { "findings_table" };

    private static string Substitute(string template, Dictionary<string, string> vars, bool htmlEncode, IReadOnlySet<string>? rawHtmlKeys = null)
    {
        return Regex.Replace(template, @"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}", m =>
        {
            var key = m.Groups[1].Value;
            if (!vars.TryGetValue(key, out var val)) return m.Value;
            if (!htmlEncode || (rawHtmlKeys is not null && rawHtmlKeys.Contains(key))) return val;
            return WebUtility.HtmlEncode(val) ?? val;
        }, RegexOptions.None, TimeSpan.FromSeconds(1));
    }

    private static string SanitizeColor(string? color, string fallback) =>
        !string.IsNullOrWhiteSpace(color) && Regex.IsMatch(color.Trim(), @"^#[0-9a-fA-F]{3,8}$") ? color.Trim() : fallback;
}

/// <summary>
/// Orchestrates manual and automated nagging/escalation emails via Azure Communication Services + custom templates.
/// </summary>
public sealed class EmailEscalationService(
    ISbomStore store,
    ISecretProtector secretProtector,
    AzureCommunicationEmailClient acsClient,
    IOptions<AppOptions> appOptions,
    ILogger<EmailEscalationService> logger)
{
    public async Task<EmailDispatchLogRecord> SendNudgeAsync(
        SendEmailNudgeRequest req,
        string triggeredBy,
        CancellationToken ct = default,
        Func<VulnerabilityFindingRecord, RepositoryRecord, bool>? canViewFinding = null)
    {
        var acs = await store.GetAcsEmailSettingsAsync(ct);
        var templates = await store.ListEmailTemplatesAsync(ct);
        var template = (!string.IsNullOrWhiteSpace(req.TemplateSlug)
                ? templates.FirstOrDefault(t => t.Slug.Equals(req.TemplateSlug, StringComparison.OrdinalIgnoreCase))
                : null)
            ?? templates.FirstOrDefault(t => t.EventType == "SlaNag" && t.IsDefault)
            ?? templates.FirstOrDefault()
            ?? DefaultFallbackTemplate();

        var repos = (await store.ListRepositoriesAsync(ct)).ToDictionary(r => r.Id);
        // Non-global callers only ever email findings (and project/repo names) they are allowed to see.
        var allFindings = (await store.ListFindingsAsync(ct))
            .Where(f => canViewFinding is null ||
                        (repos.TryGetValue(f.RepositoryId, out var fr) && canViewFinding(f, fr)))
            .ToList();
        var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id);

        TeamRecord? team = req.TeamId.HasValue ? teams.GetValueOrDefault(req.TeamId.Value) : null;
        SbomReportRecord? report = req.ReportId.HasValue ? await store.GetReportByIdAsync(req.ReportId.Value, ct) : null;
        VulnerabilityFindingRecord? singleFinding = req.FindingId.HasValue ? await store.GetFindingByIdAsync(req.FindingId.Value, ct) : null;

        if (team is null && report is not null) team = teams.GetValueOrDefault(report.AssignedTeamId);
        if (team is null && singleFinding?.AssignedTeamId is not null) team = teams.GetValueOrDefault(singleFinding.AssignedTeamId.Value);

        List<VulnerabilityFindingRecord> targetFindings;
        string projectName = "All Projects";
        string repoName = "Multiple Repositories";
        string entityType = "Team";
        string entityId = team?.Id.ToString() ?? "global";
        string reportTitle = report?.Title ?? $"{team?.Name ?? "Security"} Outstanding Remediation";
        DateTimeOffset? slaDue = report?.SlaDueAt;

        if (singleFinding is not null)
        {
            targetFindings = [singleFinding];
            if (repos.TryGetValue(singleFinding.RepositoryId, out var r)) { projectName = r.ProjectName; repoName = r.Name; }
            entityType = "Finding";
            entityId = singleFinding.Id.ToString();
            slaDue = singleFinding.SlaDueAt;
        }
        else if (report is not null)
        {
            var fids = (await store.ListReportFindingIdsAsync(report.Id, ct)).ToHashSet();
            targetFindings = allFindings.Where(f => fids.Contains(f.Id) && !FindingStatuses.IsClosed(f.Status)).ToList();
            if (repos.TryGetValue(report.RepositoryId, out var r)) { projectName = r.ProjectName; repoName = r.Name; }
            entityType = "Report";
            entityId = report.Id.ToString();
        }
        else if (team is not null)
        {
            targetFindings = allFindings.Where(f => f.AssignedTeamId == team.Id && !FindingStatuses.IsClosed(f.Status)).ToList();
            var firstRepo = targetFindings.Select(f => repos.GetValueOrDefault(f.RepositoryId)).FirstOrDefault(r => r is not null);
            if (firstRepo is not null) { projectName = firstRepo.ProjectName; repoName = firstRepo.Name; }
        }
        else
        {
            targetFindings = allFindings.Where(f => !FindingStatuses.IsClosed(f.Status)).ToList();
        }

        // Compute nag count & team MTTR
        var priorLogs = await store.ListEmailDispatchLogsAsync(entityType, entityId, 50, ct);
        var nagCount = priorLogs.Count + 1;
        // MTTR covers only the team's findings (already filtered to what the caller may see), or with no team,
        // only the findings in this email — never an organisation-wide aggregate (audit X-85423c8351).
        var teamAll = team is not null ? allFindings.Where(f => f.AssignedTeamId == team.Id).ToList() : targetFindings.ToList();
        var mttrHours = ComputeMttrHours(teamAll, MttrCalculator.NormalizeMode(await store.GetAppSettingAsync("mttr.start", ct)));

        var now = DateTimeOffset.UtcNow;
        var overdueCount = targetFindings.Count(f => f.SlaDueAt.HasValue && f.SlaDueAt.Value < now);
        var kevCount = targetFindings.Count(f => f.IsKev);
        var firstReported = targetFindings.Count > 0
            ? targetFindings.Min(f => f.FirstSeenAt).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'")
            : now.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'");
        var lastReported = targetFindings.Count > 0
            ? targetFindings.Max(f => f.LastSeenAt).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'")
            : now.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'");
        var lastPriorSent = priorLogs.FirstOrDefault(l => l.Status == "Sent");
        var lastNotified = lastPriorSent is not null
            ? lastPriorSent.SentAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'")
            : "First notification";

        var recipients = ResolveRecipients(req.OverrideRecipients, team?.NotificationEmails, acs.DefaultEscalationEmails);
        var baseUrl = appOptions.Value.PublicBaseUrl.TrimEnd('/');
        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["team_name"] = team?.Name ?? "Engineering Team",
            ["project_name"] = projectName,
            ["repo_name"] = repoName,
            ["report_title"] = reportTitle,
            ["open_count"] = targetFindings.Count.ToString(),
            ["kev_count"] = kevCount.ToString(),
            ["overdue_count"] = overdueCount.ToString(),
            ["sla_due"] = slaDue?.ToString("yyyy-MM-dd") ?? "Immediate",
            ["first_reported"] = firstReported,
            ["last_reported"] = lastReported,
            ["last_notified"] = lastNotified,
            ["mttr_display"] = EmailTemplateRenderer.FormatMttr(mttrHours),
            ["nag_count"] = nagCount.ToString(),
            ["portal_url"] = report is not null ? $"{baseUrl}/reports" : $"{baseUrl}/vulnerabilities",
            ["custom_note"] = req.CustomNote ?? ""
        };

        var isPublicLogoHost = Uri.TryCreate(baseUrl, UriKind.Absolute, out var baseUri) &&
            !baseUri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) &&
            !baseUri.Host.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase) &&
            !baseUri.Host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) &&
            !System.Net.IPAddress.TryParse(baseUri.Host, out _);

        var effectiveTemplate = string.IsNullOrWhiteSpace(template.LogoUrl) && isPublicLogoHost
            ? template with { LogoUrl = $"{baseUrl}/logo.png" }
            : template;

        var (subject, html, plain) = EmailTemplateRenderer.Render(effectiveTemplate, vars, targetFindings);

        string status;
        string? messageId = null;
        string? error = null;

        if (!acs.IsEnabled || string.IsNullOrWhiteSpace(acs.EndpointUrl) || string.IsNullOrWhiteSpace(acs.AccessKeyEncrypted))
        {
            status = "Skipped";
            error = "Azure Communication Services Email is not enabled or configured yet.";
        }
        else if (recipients.Count == 0)
        {
            status = "Failed";
            error = "No recipient email addresses configured on team or default escalation list.";
        }
        else
        {
            var accessKey = await secretProtector.UnprotectAsync(acs.AccessKeyEncrypted, ct);
            var (ok, extId, err) = await acsClient.SendAsync(acs.EndpointUrl, accessKey, acs.SenderAddress, recipients, subject, html, plain, ct);
            status = ok ? "Sent" : "Failed";
            messageId = extId;
            error = err;
        }

        var log = await store.AddEmailDispatchLogAsync(new EmailDispatchLogRecord(
            0, template.Slug, template.EventType, entityType, entityId,
            string.Join(", ", recipients), subject, "AzureCommunicationServices",
            messageId, status, error, DateTimeOffset.UtcNow), ct);

        await store.AddAuditLogAsync(null, triggeredBy, "EmailNudgeDispatched", entityType, entityId,
            $"{{\"template\":\"{AuditJson.S(template.Slug)}\",\"status\":\"{AuditJson.S(status)}\",\"recipients\":{recipients.Count}}}", ct);

        return log;
    }

    public async Task<int> RunAutomatedNaggingCycleAsync(CancellationToken ct = default)
    {
        var acs = await store.GetAcsEmailSettingsAsync(ct);
        if (!acs.IsEnabled || !acs.NagEnabled) return 0;

        var teams = await store.ListTeamsAsync(ct);
        var findings = await store.ListFindingsAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var sentCount = 0;

        foreach (var team in teams)
        {
            var teamOpen = findings.Where(f => f.AssignedTeamId == team.Id && !FindingStatuses.IsClosed(f.Status)).ToList();
            if (teamOpen.Count == 0) continue;

            var hasKev = teamOpen.Any(f => f.IsKev);
            var hasOverdue = teamOpen.Any(f => f.SlaDueAt.HasValue && f.SlaDueAt.Value < now);
            if (acs.NagOverdueOnly && !hasOverdue && !hasKev) continue;

            var recipients = ResolveRecipients(null, team.NotificationEmails, acs.DefaultEscalationEmails);
            if (recipients.Count == 0) continue;

            var intervalHours = hasKev ? Math.Max(1, acs.NagKevIntervalHours) : Math.Max(1, acs.NagIntervalHours);
            var recentLogs = await store.ListEmailDispatchLogsAsync("Team", team.Id.ToString(), 5, ct);
            var lastSent = recentLogs.FirstOrDefault(l => l.Status == "Sent");
            if (lastSent is not null && now - lastSent.SentAt < TimeSpan.FromHours(intervalHours))
                continue;

            try
            {
                var log = await SendNudgeAsync(new SendEmailNudgeRequest(
                    TeamId: team.Id,
                    ReportId: null,
                    FindingId: null,
                    TemplateSlug: hasKev ? "kev-urgent-alert" : "sla-nag-reminder",
                    OverrideRecipients: null,
                    CustomNote: null), "scheduler:nag", ct);
                if (log.Status == "Sent") sentCount++;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Automated ACS nag failed for team {Team}", team.Name);
            }
        }

        return sentCount;
    }

    /// <summary>MTTR for emails uses the same definition as the dashboard (see <see cref="MttrCalculator"/>).</summary>
    public static double? ComputeMttrHours(IReadOnlyList<VulnerabilityFindingRecord> findings, string mode = MttrStartModes.EarliestOfDisclosedOrFound) =>
        MttrCalculator.ComputeHours(findings, mode);

    private static List<string> ResolveRecipients(params string?[] sources)
    {
        foreach (var src in sources)
        {
            if (string.IsNullOrWhiteSpace(src)) continue;
            var parsed = src.Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(e => e.Contains('@'))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (parsed.Count > 0) return parsed;
        }
        return [];
    }

    private static EmailTemplateRecord DefaultFallbackTemplate() => new(
        Guid.Empty, "sla-nag-reminder", "SLA Nudge", "SlaNag",
        "[Muster] {{team_name}}: {{open_count}} outstanding vulnerabilities",
        "Remediation Reminder",
        "<p>Hi {{team_name}}, you have {{open_count}} open findings ({{kev_count}} KEV, {{overdue_count}} overdue).</p>{{findings_table}}",
        "Sent by Muster", "#4F46E5", "#22D3EE", "#0F172A", "", "Firm", true, DateTimeOffset.UtcNow);
}
